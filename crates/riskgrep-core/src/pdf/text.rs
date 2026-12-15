//! The text layer of a document. The streams a page draws are read in the order
//! they are drawn in, each form where it is drawn, and only what decides which
//! characters are drawn and where is kept of them: one stream of text operators
//! ([`Reading`]). hayro-interpret finds the characters in that and where they
//! stand, and [`Layer`] writes them down. So text is read wherever it is drawn,
//! whatever its size, colour, render mode, or layer, outside the page or a clip
//! too, and however deep in forms, in the font its form was drawn with if it
//! names none, and text that forms continue stays in one piece. Annotations'
//! appearances, patterns, soft masks, and the glyphs of Type 3 fonts are read
//! after that, each by itself. Images are never decoded.
//!
//! A form drawn many times is read again only as far as that can add anything:
//! not if it has no text, nor right after itself at the same place, and
//! [`AGAIN_MAX`] bytes at most on a page, after which the page says so.
//!
//! hayro skips what it cannot read and says nothing, so this module looks for
//! that itself ([`super::flag`]).

use super::cover::{Cover, Images};
use super::helper::{Answer, Document, PageText};
use super::{content, flag, Refusal, UNMAPPED_MAX_PERCENT};
use hayro_interpret::font::{Glyph, GlyphRun, PositionedGlyph};
use hayro_interpret::hayro_cmap::BfString;
use hayro_interpret::hayro_syntax::content::ops::TypedInstruction as Op;
use hayro_interpret::hayro_syntax::content::TypedIter;
use hayro_interpret::hayro_syntax::object::{
    Array, Dict, Name, Number, Object, ObjectIdentifier, Rect as Bounds, Stream,
};
use hayro_interpret::hayro_syntax::page::{Page, Resources};
use hayro_interpret::hayro_syntax::xref::XRef;
use hayro_interpret::hayro_syntax::{LoadPdfError, Pdf};
use hayro_interpret::kurbo::{Affine, BezPath, Point, Rect, Vec2};
use hayro_interpret::{
    interpret, BlendMode, ClipPath, Context, Device, DrawMode, DrawProps, Image, ImageDrawProps,
    InterpreterCache, InterpreterSettings, InterpreterWarning, SoftMask,
};
use std::collections::{HashMap, HashSet, VecDeque};
use std::io::Write;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::Arc;

/// An operator no document has, put after a content stream to tell whether the
/// library got that far.
const END: &[u8] = b"RiskGrepEndOfStream";

/// Bytes of streams read again on one page because they are drawn again, with
/// [`AGAIN_COST`] more for each time.
const AGAIN_MAX: usize = 1 << 20;
const AGAIN_COST: usize = 16;

/// The share of a page, in percent, that its images must cover for a page
/// without text to count as one that shows images. Less is a logo or an
/// ornament.
const IMAGES_MIN_PERCENT: f64 = 10.0;

/// The size the library takes for a page without one.
const A4: Rect = Rect::new(0.0, 0.0, 595.0, 842.0);

/// Where nothing is cut off, though numbers stay finite.
const EVERYWHERE: Rect = Rect::new(-1e9, -1e9, 1e9, 1e9);

/// Forms drawn inside each other that are read in place. Deeper ones are read
/// by themselves.
const DEPTH_MAX: usize = 64;

/// Shows a glyph where the text before it ended, in the font the library takes
/// where there is none by the name.
const PLACE: &[u8] = b"/RiskGrepNoFont 1 Tf 0 Ts 0 Tr (x) Tj\n";

/// Bytes of text operators collected before they are interpreted.
const RUN_MAX: usize = 256 << 10;

/// Read every page of the document in `data`, in order.
pub fn read(data: Vec<u8>, answer: &mut Answer) {
    let doc = match Pdf::new(data) {
        Ok(doc) => doc,
        Err(LoadPdfError::Decryption(_)) => return answer.refused(Refusal::Encrypted),
        Err(_) => return answer.refused(Refusal::Structure),
    };
    let pages = doc.pages();
    let besides = catch_unwind(AssertUnwindSafe(|| content::document(&doc)));
    answer.pages(
        pages.len() as u32,
        &besides.unwrap_or(Document {
            // Something is there that could not be read.
            missing: 1,
            ..Document::default()
        }),
    );
    let mut reader = Reader::default();
    for page in pages.iter() {
        let left = answer.left();
        let read = catch_unwind(AssertUnwindSafe(|| reader.page(page, left)));
        if read.is_err() {
            // It may hold state the panic left half-made.
            reader = Reader::default();
        }
        if !answer.page(read.as_ref().ok()) {
            break;
        }
    }
    answer.done();
}

/// What is kept from one page to the next.
#[derive(Default)]
struct Reader<'a> {
    cache: InterpreterCache<'a>,
    /// Streams known to draw no text and nothing else that could.
    blank: HashSet<ObjectIdentifier>,
    /// The images of a form.
    images: HashMap<ObjectIdentifier, Images>,
    /// Type 3 fonts whose glyphs were read. Text in a glyph is given to the
    /// first page with the font.
    fonts: HashSet<ObjectIdentifier>,
}

/// The resources a stream names things in.
struct Scope<'a> {
    resources: Resources<'a>,
    /// Which of the streams being read they are the own ones of, counting from
    /// 1, or 0 for one that is not being read now.
    owner: usize,
}

impl Scope<'_> {
    /// Tells it from others, as [`place`] does a dictionary.
    fn names(&self) -> usize {
        let r = &self.resources;
        let all = [&r.fonts, &r.x_objects, &r.patterns, &r.ext_g_states];
        let places = all.map(place);
        places.iter().fold(0, |h, p| h.rotate_left(13) ^ p)
    }
}

/// Where a dictionary is in the document, which tells it from others. No
/// dictionary is at 0.
fn place(dict: &Dict<'_>) -> usize {
    match dict.is_empty() {
        true => 1,
        false => dict.data().as_ptr() as usize,
    }
}

/// A font as a stream has set it.
#[derive(Clone)]
struct Font<'a> {
    scope: Rc<Scope<'a>>,
    /// Its name in `scope`, or that of the graphics state that has it.
    name: Vec<u8>,
    in_state: bool,
    size: f64,
    /// The font's [`place`], or 0 when there is none by that name.
    at: usize,
    /// As [`Scope::owner`], for the stream that set it.
    owner: usize,
    /// Whether a viewer would use it here: not where a pattern or a mask sets
    /// no font, which only might mean the one in use outside of it.
    certain: bool,
}

/// What of the graphics state decides how text is read.
#[derive(Clone)]
struct State<'a> {
    matrix: Affine,
    /// The same since the stream being read began, also where [`transform`]
    /// leaves `matrix` as it is.
    ///
    /// [`transform`]: State::transform
    own: Affine,
    font: Option<Rc<Font<'a>>>,
    spacing: Spacing,
    leading: f64,
    /// Where the line began.
    line: Affine,
    /// Where the next text goes, or `None` for where the last text ended.
    next: Option<Affine>,
    /// The bounds of what can be seen, in the space of the stream being read.
    clip: Rect,
}

#[derive(Clone, Copy, PartialEq)]
struct Spacing {
    chars: f64,
    words: f64,
    /// In percent.
    scale: f64,
    rise: f64,
    mode: i64,
}

const PLAIN: Spacing = Spacing {
    chars: 0.0,
    words: 0.0,
    scale: 100.0,
    rise: 0.0,
    mode: 0,
};

impl Default for State<'_> {
    fn default() -> Self {
        State {
            matrix: Affine::IDENTITY,
            own: Affine::IDENTITY,
            font: None,
            spacing: PLAIN,
            leading: 0.0,
            line: Affine::IDENTITY,
            next: Some(Affine::IDENTITY),
            clip: EVERYWHERE,
        }
    }
}

impl State<'_> {
    /// Apply `by` before the matrix, unless everything would end up in one
    /// place: text drawn like that is read as if it were not.
    fn transform(&mut self, by: Affine) {
        self.own *= by;
        let new = self.matrix * by;
        if new.is_finite() && new.determinant().abs() > 1e-18 {
            self.matrix = new;
        }
    }

    fn move_line(&mut self, x: f64, y: f64) {
        self.line *= Affine::translate((x, y));
        self.next = Some(self.line);
    }
}

/// What reading a stream found out about it: whether it, or a form in it, has
/// text, and what it takes from whatever draws it.
#[derive(Clone, Copy, Default)]
struct Found {
    text: bool,
    font: bool,
    names: bool,
}

/// What a stream is taken to have while that is not known.
const ANYTHING: Found = Found {
    text: true,
    font: true,
    names: true,
};

/// A stream being read.
struct Active {
    /// With the font and the resources it is drawn with; none for a page.
    key: Option<Key>,
    place: Place,
    found: Found,
    /// Whether nothing it draws was left out for being drawn by itself.
    whole: bool,
    /// Its images, if it is a form.
    images: Images,
}

impl Active {
    /// It draws `images`, which count for the page at once if it is the page.
    fn draw(&mut self, images: &[Rect], state: &State<'_>, page: &mut Cover) {
        let drawn = images.iter().map(|i| state.own.transform_rect_bbox(*i));
        for image in drawn.filter(Rect::is_finite) {
            let seen = image.intersect(state.clip);
            match self.key {
                None => page.add(seen),
                Some(_) => self.images.add(seen),
            }
        }
    }
}

/// The matrix a stream is drawn with, exactly: however small the page is
/// scaled, two places are two.
type Place = [u64; 6];

/// A stream with what its text depends on: the places of the font and of the
/// resources it takes from whatever draws it, or 0.
type Key = (ObjectIdentifier, usize, usize);

/// A stream to read by itself.
struct Waiting<'a> {
    stream: Stream<'a>,
    state: State<'a>,
    scope: Rc<Scope<'a>>,
}

/// The reading of one page.
struct Reading<'a, 'r> {
    reader: &'r mut Reader<'a>,
    xref: &'a XRef,
    layer: Layer,
    flags: u8,
    cover: Cover,
    /// What is being read, the innermost last.
    active: Vec<Active>,
    read: HashMap<ObjectIdentifier, Found>,
    keys: HashSet<Key>,
    /// The same with the place they were drawn at, and what `shown` was then.
    placed: HashMap<(Key, Place), usize>,
    /// Pieces of text shown so far.
    shown: usize,
    /// Bytes read again so far.
    again: usize,
    waiting: VecDeque<Waiting<'a>>,
    waited: HashSet<Key>,
    /// The text operators not yet interpreted, and the resources they are for.
    ops: Vec<u8>,
    scope: Option<Rc<Scope<'a>>>,
    /// What `ops` has set so far.
    font: Option<Rc<Font<'a>>>,
    spacing: Spacing,
    context: Option<Context<'a>>,
    missing: Arc<AtomicBool>,
}

impl<'a> Reader<'a> {
    /// The text of `page`, to just past `max` bytes.
    fn page(&mut self, page: &Page<'a>, max: usize) -> PageText {
        #[cfg(test)]
        tests::before_page();
        let shown = rect(page.intersected_crop_box());
        let mut run = Reading {
            reader: self,
            xref: page.xref(),
            layer: Layer::new(max),
            flags: 0,
            cover: Cover::new(match shown.is_zero_area() {
                true => A4,
                false => shown,
            }),
            active: Vec::new(),
            read: HashMap::new(),
            keys: HashSet::new(),
            placed: HashMap::new(),
            shown: 0,
            again: 0,
            waiting: VecDeque::new(),
            waited: HashSet::new(),
            ops: Vec::new(),
            scope: None,
            font: None,
            spacing: PLAIN,
            context: None,
            missing: Arc::default(),
        };
        let scope = Rc::new(Scope {
            resources: page.resources().clone(),
            owner: 0,
        });
        let (data, flags) = content::of_page(page);
        run.flags |= flags;
        let whole = Active {
            key: None,
            place: [0; 6],
            found: Found::default(),
            whole: true,
            images: Images::default(),
        };
        run.stream(whole, data, State::default(), &scope);
        let (mut values, mut written) = (Vec::new(), false);
        for annotation in content::annotations(page) {
            for stream in content::appearances(&annotation) {
                run.wait(stream, State::default(), &scope);
            }
            let own = content::values(&annotation);
            written |= !own.is_empty();
            values.extend(own);
            values.extend(content::link(&annotation));
        }
        while let Some(w) = run.waiting.pop_front() {
            run.flush();
            run.layer.start();
            run.draw(w.stream, w.state, &w.scope);
        }
        run.flush();
        if run.missing.load(Relaxed) {
            run.flags |= flag::MISSING;
        }
        let (mut layer, flags, cover) = (run.layer, run.flags, run.cover);
        // Where a link leads is not what the page says.
        let no_text = !written && layer.text.trim().is_empty();
        // What was typed into a field or written in a note is mostly drawn too.
        for value in values {
            if !layer.text.contains(value.trim()) {
                layer.start();
                layer.text.push_str(&value);
            }
        }
        let mut out = PageText::from(layer.text);
        out.flags = flags;
        if out.flags & flag::DAMAGED != 0 {
            // What is left of a cut stream seldom ends between operators.
            out.flags &= !flag::STOPPED;
        }
        if layer.unmapped * 100 > layer.glyphs * UNMAPPED_MAX_PERCENT {
            out.flags |= flag::UNMAPPED;
        }
        if out.flags == 0 && no_text && cover.percent() >= IMAGES_MIN_PERCENT {
            out.flags = flag::IMAGES;
        }
        out
    }
}

impl<'a> Reading<'a, '_> {
    /// Read a stream that a page draws, unless that can add nothing. The
    /// streams around it learn what it has and takes all the same, so that
    /// they are read again where that matters.
    fn draw(&mut self, stream: Stream<'a>, mut state: State<'a>, outer: &Rc<Scope<'a>>) {
        let id = stream.obj_id();
        let dict = stream.dict();
        if let Some(matrix) = dict.get::<[f64; 6]>(b"Matrix") {
            state.transform(Affine::new(matrix));
        }
        if self.reader.blank.contains(&id) {
            return self.images_of(id, &state);
        }
        let font = state.font.as_ref().map_or(0, |f| f.at);
        let full = (id, font, outer.names());
        let key = |found: Found| {
            let font = if found.font { full.1 } else { 0 };
            (id, font, if found.names { full.2 } else { 0 })
        };
        // Zero has two forms.
        let place = state.matrix.as_coeffs().map(|c| (c + 0.0).to_bits());
        let before = self.read.get(&id).copied();
        if let Some(found) = before {
            self.pass_on(found, &state);
        }
        if let Some(i) = self.active.iter().position(|a| a.key == Some(full)) {
            // It draws itself, by way of those after it. What it has is being
            // read, but not at this place.
            let here = self.active[i].place == place;
            for between in &mut self.active[i + 1..] {
                between.found = ANYTHING;
                between.whole &= here;
            }
            return;
        }
        if let Some(found) = before {
            let key = key(found);
            let known = self.keys.contains(&key) && !found.text;
            // Where it was the last to show text, that would only come twice.
            // After other text, what follows may go on from its end.
            if known || self.placed.get(&(key, place)) == Some(&self.shown) {
                return self.images_of(id, &state);
            }
        }
        let same = |a: &Active| a.key.is_some_and(|k| k.0 == id);
        let again = before.is_some() || self.active.iter().any(same);
        if again && self.again >= AGAIN_MAX {
            self.flags |= flag::CAPPED;
            return;
        }
        if self.active.len() >= DEPTH_MAX {
            self.pass_on(ANYTHING, &state);
            return self.wait(stream, state, outer);
        }
        let (data, flags) = content::decode(&stream);
        self.flags |= flags;
        if again {
            self.again += data.len() + AGAIN_COST;
        }
        let own = self.resources(dict, self.active.len() + 1);
        let scope = own.as_ref().unwrap_or(outer);
        let active = Active {
            key: Some(full),
            place,
            found: Found::default(),
            whole: true,
            images: Images::default(),
        };
        let drawn = state.clone();
        state.own = Affine::IDENTITY;
        state.clip = dict.get::<Bounds>(b"BBox").map_or(EVERYWHERE, rect);
        let (blank, active) = self.stream(active, data, state, scope);
        self.reader.images.insert(id, active.images);
        self.images_of(id, &drawn);
        // One that uses names of its caller may find others on another page.
        if blank && flags == 0 && !active.found.names {
            self.reader.blank.insert(id);
        }
        let all = self.read.entry(id).or_default();
        all.text |= active.found.text;
        all.font |= active.found.font;
        all.names |= active.found.names;
        let key = key(*all);
        if active.whole {
            self.keys.insert(key);
            self.placed.insert((key, place), self.shown);
        }
    }

    /// The stream being read draws the images of a form.
    fn images_of(&mut self, form: ObjectIdentifier, state: &State<'a>) {
        if let (Some(a), Some(form)) = (self.active.last_mut(), self.reader.images.get(&form)) {
            a.draw(form.all(), state, &mut self.cover);
        }
    }

    /// It draws an image.
    fn image(&mut self, state: &State<'a>) {
        let unit = [Rect::new(0.0, 0.0, 1.0, 1.0)];
        if let Some(a) = self.active.last_mut() {
            a.draw(&unit, state, &mut self.cover);
        }
    }

    /// Tell the streams being read that one they draw has text, or takes its
    /// font from them. That it takes names they know from drawing it.
    fn pass_on(&mut self, found: Found, state: &State<'a>) {
        if found.text {
            self.found(0, |f| f.text = true);
        }
        if found.font {
            let owner = state.font.as_ref().map_or(0, |f| f.owner);
            self.found(owner, |f| f.font = true);
        }
    }

    /// The resources that `dict` has of its own.
    fn resources(&mut self, dict: &Dict<'a>, owner: usize) -> Option<Rc<Scope<'a>>> {
        let own = dict.get::<Object<'a>>(b"Resources");
        if own.is_none() && dict.get_ref(b"Resources").is_some() {
            self.flags |= flag::ABSENT;
        }
        let own = own?.into_dict()?;
        Some(Rc::new(Scope {
            resources: Resources::new(own),
            owner,
        }))
    }

    /// Read `stream` later, by itself.
    fn wait(&mut self, stream: Stream<'a>, mut state: State<'a>, scope: &Rc<Scope<'a>>) {
        let font = state.font.as_ref().map_or(0, |f| f.at);
        let key = (stream.obj_id(), font, scope.names());
        if !self.waited.insert(key) {
            return;
        }
        // Nothing that is being read now is when its turn comes.
        state.font = state.font.map(|f| {
            Rc::new(Font {
                owner: 0,
                ..Font::clone(&f)
            })
        });
        self.waiting.push_back(Waiting {
            stream,
            state,
            scope: Rc::new(Scope {
                resources: scope.resources.clone(),
                owner: 0,
            }),
        });
    }

    /// Something was found out about the streams being read inside of `owner`:
    /// what they take from it, or what they all have where it is 0.
    fn found(&mut self, owner: usize, mark: impl Fn(&mut Found)) {
        let inside = self.active[owner..].iter_mut();
        inside.for_each(|a| mark(&mut a.found));
    }

    /// Draw what `name` stands for in `named`, if that can draw text. Returns
    /// whether it can, or is missing.
    fn named(
        &mut self,
        named: &Dict<'a>,
        name: &Name<'_>,
        state: &State<'a>,
        read: impl FnOnce(&mut Self, Stream<'a>),
    ) -> bool {
        match content::follow(named, name, self.xref) {
            Some(Object::Stream(s)) => {
                let kind = s.dict().get::<Name<'_>>(b"Subtype");
                let image = kind.is_some_and(|k| k.as_ref() == b"Image");
                if image {
                    self.image(state);
                } else {
                    read(self, s);
                }
                !image
            }
            // A shading.
            Some(Object::Dict(_)) => false,
            _ => {
                self.flags |= flag::ABSENT;
                true
            }
        }
    }

    /// Read one content stream and what it draws. Returns whether it has no
    /// text and draws nothing else that might, and what was found out about it.
    fn stream(
        &mut self,
        active: Active,
        mut data: Vec<u8>,
        mut state: State<'a>,
        scope: &Rc<Scope<'a>>,
    ) -> (bool, Active) {
        self.active.push(active);
        let me = self.active.len();
        data.push(b'\n');
        data.extend_from_slice(END);
        let resources = &scope.resources;
        let mut names = HashSet::new();
        let mut saved: Vec<State<'a>> = Vec::new();
        // The bounds of the path so far, and whether it is complete.
        let (mut path, mut painted): (Option<Rect>, bool) = (None, true);
        let (mut more, mut ended, mut in_text) = (false, false, false);
        let mut ops = TypedIter::new(&data);
        while let Some(op) = ops.next() {
            if self.layer.full() {
                ended = true;
                break;
            }
            ended = false;
            let points: &[Point] = match &op {
                Op::MoveTo(p) => &[at(&p.0, &p.1)],
                Op::LineTo(p) => &[at(&p.0, &p.1)],
                Op::CubicTo(p) => &[at(&p.0, &p.1), at(&p.2, &p.3), at(&p.4, &p.5)],
                Op::CubicStartTo(p) => &[at(&p.0, &p.1), at(&p.2, &p.3)],
                Op::CubicEndTo(p) => &[at(&p.0, &p.1), at(&p.2, &p.3)],
                Op::RectPath(r) => {
                    let (from, size) = (at(&r.0, &r.1), at(&r.2, &r.3).to_vec2());
                    let (x, y) = (from + Vec2::new(size.x, 0.0), from + Vec2::new(0.0, size.y));
                    &[from, x, y, from + size]
                }
                _ => &[],
            };
            for p in points {
                let p = state.own * *p;
                let before = path.filter(|_| !painted);
                path = Some(before.map_or(Rect::from_points(p, p), |r| r.union_pt(p)));
                painted = false;
            }
            match op {
                Op::SaveState(_) => {
                    if in_text {
                        self.settle(&mut state);
                    }
                    saved.push(state.clone());
                }
                Op::RestoreState(_) => {
                    if let Some(before) = saved.pop() {
                        state = before;
                    }
                }
                Op::Transform(m) => {
                    if in_text {
                        self.settle(&mut state);
                    }
                    let m = [m.0, m.1, m.2, m.3, m.4, m.5];
                    state.transform(Affine::new(m.map(|n| n.as_f64())));
                }
                Op::BeginText(_) => {
                    in_text = true;
                    state.line = Affine::IDENTITY;
                    state.next = Some(Affine::IDENTITY);
                }
                Op::EndText(_) => in_text = false,
                Op::SetTextMatrix(m) => {
                    let m = [m.0, m.1, m.2, m.3, m.4, m.5];
                    state.line = Affine::new(m.map(|n| n.as_f64()));
                    state.next = Some(state.line);
                }
                Op::NextLine(n) => state.move_line(n.0.as_f64(), n.1.as_f64()),
                Op::NextLineAndSetLeading(n) => {
                    state.leading = -n.1.as_f64();
                    state.move_line(n.0.as_f64(), n.1.as_f64());
                }
                Op::NextLineUsingLeading(_) => state.move_line(0.0, -state.leading),
                Op::TextLeading(n) => state.leading = n.0.as_f64(),
                Op::CharacterSpacing(n) => state.spacing.chars = n.0.as_f64(),
                Op::WordSpacing(n) => state.spacing.words = n.0.as_f64(),
                Op::HorizontalScaling(n) => state.spacing.scale = n.0.as_f64(),
                Op::TextRise(n) => state.spacing.rise = n.0.as_f64(),
                Op::TextRenderingMode(n) => {
                    // 4 to 7 are 0 to 3 that clip too, for which the library
                    // would keep every outline.
                    let mode = n.0.as_i64();
                    state.spacing.mode = if (0..8).contains(&mode) { mode % 4 } else { 0 };
                }
                Op::ShowText(t) => {
                    self.show(&mut state, |out| string(out, t.0.as_bytes()));
                }
                Op::ShowTexts(t) => {
                    self.show(&mut state, |out| {
                        for item in t.0.iter::<Object<'_>>() {
                            match item {
                                Object::Number(n) => numbers(out, &[n.as_f64()]),
                                Object::String(s) => string(out, s.as_bytes()),
                                _ => {}
                            }
                        }
                    });
                }
                Op::NextLineAndShowText(t) => {
                    state.move_line(0.0, -state.leading);
                    self.show(&mut state, |out| string(out, t.0.as_bytes()));
                }
                Op::ShowTextWithParameters(t) => {
                    state.spacing.words = t.0.as_f64();
                    state.spacing.chars = t.1.as_f64();
                    state.move_line(0.0, -state.leading);
                    self.show(&mut state, |out| string(out, t.2.as_bytes()));
                }
                Op::TextFont(t) => {
                    self.found(scope.owner, |f| f.names = true);
                    let font = resources.get_font(t.0);
                    if let Some(font) = &font {
                        if names.insert((b'f', t.0.to_vec())) {
                            self.glyphs(font, scope);
                        }
                    }
                    state.font = Some(Rc::new(Font {
                        scope: Rc::clone(scope),
                        name: t.0.to_vec(),
                        in_state: false,
                        size: t.1.as_f64(),
                        at: font.as_ref().map_or(0, place),
                        owner: me,
                        certain: true,
                    }));
                }
                Op::SetGraphicsState(gs) => {
                    self.found(scope.owner, |f| f.names = true);
                    let Some(dict) = resources.get_ext_g_state(gs.0) else {
                        continue;
                    };
                    if dict.contains_key(b"Font") {
                        let pair = dict.get::<Array<'a>>(b"Font").unwrap_or_default();
                        let font = pair.iter::<Object<'a>>().next();
                        let font = font.and_then(Object::into_dict);
                        state.font = Some(Rc::new(Font {
                            scope: Rc::clone(scope),
                            name: gs.0.to_vec(),
                            in_state: true,
                            size: 0.0,
                            at: font.as_ref().map_or(0, place),
                            owner: me,
                            certain: true,
                        }));
                    }
                    let mask = dict.get::<Dict<'a>>(b"SMask");
                    if let Some(group) = mask
                        .and_then(|m| content::follow(&m, b"G", self.xref))
                        .and_then(Object::into_stream)
                    {
                        more = true;
                        self.wait(group, state.around(), scope);
                    }
                }
                Op::XObject(x) => {
                    self.found(scope.owner, |f| f.names = true);
                    if in_text {
                        self.settle(&mut state);
                    }
                    more |= self.named(&resources.x_objects, x.0, &state, |run, form| {
                        run.draw(form, state.clone(), scope);
                    });
                }
                Op::InlineImage(_) => self.image(&state),
                Op::ClipNonZero(_) | Op::ClipEvenOdd(_) => {
                    if let Some(path) = path.filter(|_| !painted) {
                        state.clip = state.clip.intersect(path);
                    }
                }
                Op::EndPath(_)
                | Op::StrokePath(_)
                | Op::CloseAndStrokePath(_)
                | Op::FillPathNonZero(_)
                | Op::FillPathNonZeroCompatibility(_)
                | Op::FillPathEvenOdd(_)
                | Op::FillAndStrokeNonZero(_)
                | Op::FillAndStrokeEvenOdd(_)
                | Op::CloseFillAndStrokeNonZero(_)
                | Op::CloseFillAndStrokeEvenOdd(_) => painted = true,
                Op::NonStrokeColorNamed(n) => {
                    if let Some(name) = n.1.filter(|n| names.insert((b'p', n.to_vec()))) {
                        more |= self.pattern(name, &state, scope);
                    }
                }
                Op::StrokeColorNamed(n) => {
                    if let Some(name) = n.1.filter(|n| names.insert((b'p', n.to_vec()))) {
                        more |= self.pattern(name, &state, scope);
                    }
                }
                Op::Fallback(op) => ended = &**op == END,
                _ => {}
            }
        }
        if !ended {
            more = true;
            self.flags |= flag::STOPPED;
        }
        let active = self.active.pop().expect("pushed above");
        (!active.found.text && !more, active)
    }

    fn pattern(&mut self, name: &Name<'_>, state: &State<'a>, scope: &Rc<Scope<'a>>) -> bool {
        self.found(scope.owner, |f| f.names = true);
        self.named(&scope.resources.patterns, name, state, |run, pattern| {
            run.wait(pattern, state.around(), scope);
        })
    }

    /// Read the glyphs of a Type 3 font, which are content streams, later.
    fn glyphs(&mut self, font: &Dict<'a>, scope: &Rc<Scope<'a>>) {
        let Some(glyphs) = font.get::<Dict<'a>>(b"CharProcs") else {
            return;
        };
        if font
            .obj_id()
            .is_some_and(|id| !self.reader.fonts.insert(id))
        {
            return;
        }
        let own = self.resources(font, 0);
        for name in glyphs.keys() {
            if let Some(Object::Stream(glyph)) = content::follow(&glyphs, &name, self.xref) {
                self.wait(glyph, State::default(), own.as_ref().unwrap_or(scope));
            }
        }
    }

    /// Add an operator that shows the text `write` writes.
    fn show(&mut self, state: &mut State<'a>, write: impl FnOnce(&mut Vec<u8>)) {
        self.shown += 1;
        self.found(0, |f| f.text = true);
        let owner = state.font.as_ref().map_or(0, |f| f.owner);
        self.found(owner, |f| f.font = true);
        let fits = match (&state.font, &self.scope) {
            (Some(font), Some(scope)) => Rc::ptr_eq(&font.scope, scope),
            (Some(_), None) => self.ops.is_empty(),
            // None set yet, so that the library takes its own.
            (None, _) => self.font.is_none(),
        };
        if !fits || (self.ops.len() > RUN_MAX && state.next.is_some()) {
            self.settle(state);
            self.flush();
        }
        let ops = &mut self.ops;
        if let Some(font) = &state.font {
            self.scope = Some(Rc::clone(&font.scope));
            if !self.font.as_ref().is_some_and(|f| Rc::ptr_eq(f, font)) {
                ops.push(b'/');
                for b in &font.name {
                    let _ = write!(ops, "#{b:02x}");
                }
                ops.push(b' ');
                if font.in_state {
                    ops.extend_from_slice(b"gs\n");
                } else {
                    numbers(ops, &[font.size]);
                    ops.extend_from_slice(b"Tf\n");
                }
                self.font = Some(Rc::clone(font));
            }
        }
        let (now, set) = (state.spacing, self.spacing);
        for (now, set, op) in [
            (now.chars, set.chars, "Tc\n"),
            (now.words, set.words, "Tw\n"),
            (now.scale, set.scale, "Tz\n"),
            (now.rise, set.rise, "Ts\n"),
            (now.mode as f64, set.mode as f64, "Tr\n"),
        ] {
            if now != set {
                numbers(ops, &[now]);
                ops.extend_from_slice(op.as_bytes());
            }
        }
        self.spacing = now;
        if let Some(next) = state.next.take() {
            numbers(ops, &(state.matrix * next).as_coeffs());
            ops.extend_from_slice(b"Tm\n");
        }
        ops.push(b'[');
        let start = ops.len();
        write(ops);
        let given = state.font.as_ref().is_some_and(|f| f.at != 0 && f.certain);
        if !given && ops[start..].contains(&b'<') {
            self.flags |= flag::UNNAMED;
        }
        ops.extend_from_slice(b"]TJ\n");
    }

    /// Find out where the next text goes, if that is where the last one ended,
    /// so that other text can come first.
    fn settle(&mut self, state: &mut State<'a>) {
        if state.next.is_some() {
            return;
        }
        // One more glyph shows the place. The rectangle, the only one there is,
        // tells the layer that it comes.
        self.layer.place = None;
        if !self.ops.is_empty() {
            self.ops.extend_from_slice(b"0 0 9 9 re f ");
            self.ops.extend_from_slice(PLACE);
            self.flush();
        }
        let [a, b, c, d, x, y] = (state.matrix * state.line).as_coeffs();
        let at = self.layer.place.take().unwrap_or(Point::new(x, y));
        state.next = Some(state.matrix.inverse() * Affine::new([a, b, c, d, at.x, at.y]));
    }

    /// Write the text of the operators so far to `layer`.
    fn flush(&mut self) {
        let data = std::mem::take(&mut self.ops);
        let scope = self.scope.take();
        (self.font, self.spacing) = (None, PLAIN);
        if data.is_empty() {
            return;
        }
        let context = self.context.get_or_insert_with(|| {
            let missing = Arc::clone(&self.missing);
            let settings = InterpreterSettings {
                // Text in a font that does not load is drawn only where it is
                // ASCII. The other warnings are about images and annotations.
                warning_sink: Arc::new(move |warning| {
                    if matches!(warning, InterpreterWarning::UnsupportedFont) {
                        missing.store(true, Relaxed);
                    }
                }),
                ..InterpreterSettings::default()
            };
            let cache = &self.reader.cache;
            Context::new(Affine::IDENTITY, EVERYWHERE, cache, self.xref, settings)
        });
        let none = Dict::empty;
        let of = |dict: for<'b> fn(&'b Resources<'a>) -> &'b Dict<'a>| {
            scope
                .as_ref()
                .map_or_else(none, |s| dict(&s.resources).clone())
        };
        let only = Resources {
            ext_g_states: of(|r| &r.ext_g_states),
            fonts: of(|r| &r.fonts),
            properties: none(),
            color_spaces: none(),
            x_objects: none(),
            patterns: none(),
            shadings: none(),
        };
        interpret(TypedIter::new(&data), &only, context, &mut self.layer);
    }
}

impl<'a> State<'a> {
    /// What a pattern or a mask set now might take from this.
    fn around(&self) -> State<'a> {
        let font = self.font.as_ref().map(|f| {
            Rc::new(Font {
                certain: false,
                ..Font::clone(f)
            })
        });
        State {
            font,
            ..State::default()
        }
    }
}

fn rect(r: Bounds) -> Rect {
    Rect::new(r.x0, r.y0, r.x1, r.y1).abs()
}

fn at(x: &Number, y: &Number) -> Point {
    Point::new(x.as_f64(), y.as_f64())
}

/// Write operands.
fn numbers(out: &mut Vec<u8>, all: &[f64]) {
    for n in all {
        let n = if n.is_finite() { *n } else { 0.0 };
        let _ = write!(out, "{n} ");
    }
}

fn string(out: &mut Vec<u8>, bytes: &[u8]) {
    if bytes.is_empty() {
        return;
    }
    out.push(b'<');
    for b in bytes {
        out.extend_from_slice(&[
            b"0123456789abcdef"[usize::from(b >> 4)],
            b"0123456789abcdef"[usize::from(b & 15)],
        ]);
    }
    out.push(b'>');
}

/// The last glyph drawn.
struct Last {
    origin: Point,
    /// Where the next glyph of the same word starts.
    end: Point,
    /// Unit vector along the baseline.
    along: (f64, f64),
    /// The em, in the page's units.
    em: f64,
    space: bool,
}

struct Layer {
    text: String,
    max: usize,
    glyphs: usize,
    /// Glyphs that stand for no character the document names.
    unmapped: usize,
    last: Option<Last>,
    /// The run last drawn, when it was filled. Some render modes draw each run
    /// twice, filled and then stroked.
    filled: Option<Run>,
    /// Whether the next glyph only shows a place, and that place.
    placing: bool,
    place: Option<Point>,
}

/// What tells a run of glyphs from another: its characters' codes, as a hash,
/// and where it starts and ends.
#[derive(PartialEq)]
struct Run {
    codes: u64,
    ends: [Option<Affine>; 2],
}

impl Run {
    fn of(run: &GlyphRun<'_, '_>, props: &DrawProps<'_>) -> Run {
        let glyphs = run.glyphs();
        let place = |g: Option<&PositionedGlyph<'_>>| g.map(|g| props.transform * g.transform());
        // FNV-1a, a code at a time.
        let codes = glyphs.iter().fold(0xcbf2_9ce4_8422_2325, |h: u64, g| {
            (h ^ u64::from(g.char_code())).wrapping_mul(0x0100_0000_01b3)
        });
        Run {
            codes,
            ends: [place(glyphs.first()), place(glyphs.last())],
        }
    }
}

impl Layer {
    fn new(max: usize) -> Layer {
        Layer {
            text: String::new(),
            max,
            glyphs: 0,
            unmapped: 0,
            last: None,
            filled: None,
            placing: false,
            place: None,
        }
    }

    fn full(&self) -> bool {
        self.text.len() > self.max
    }

    /// Begin text that does not go on where the last did.
    fn start(&mut self) {
        if !self.text.is_empty() && !self.text.ends_with('\n') {
            self.text.push('\n');
        }
        self.last = None;
        self.filled = None;
    }

    /// Write what separates `next` from the last glyph: nothing inside a
    /// word, a space for a gap along the line, else a line feed.
    fn separate(&mut self, next: &Last) {
        let Some(last) = &self.last else { return };
        let em = last.em.max(next.em).max(1e-9);
        let gap = |from: Point| {
            let (x, y) = (next.origin.x - from.x, next.origin.y - from.y);
            (
                (x * last.along.0 + y * last.along.1) / em,
                (y * last.along.0 - x * last.along.1) / em,
            )
        };
        let turned = last.along.0 * next.along.0 + last.along.1 * next.along.1 < 0.99;
        let (ahead, across) = gap(last.end);
        if turned || across.abs() > 0.5 || gap(last.origin).0 < -0.5 {
            self.text.push('\n');
        } else if ahead > 0.15 && !last.space && !next.space {
            self.text.push(' ');
        }
    }

    /// Write the characters `glyph` stands for.
    fn write(&mut self, glyph: &Glyph<'_>, at: Affine) {
        let [a, b, _, _, x, y] = at.as_coeffs();
        let scale = a.hypot(b);
        // In thousandths of an em, as the transform expects.
        let advance = match glyph {
            Glyph::Outline(g) => g.advance_width(),
            Glyph::Type3(g) => g.advance_width(),
        };
        let mut next = Last {
            origin: Point::new(x, y),
            end: at * Point::new(advance.map_or(500.0, f64::from), 0.0),
            along: if scale > 0.0 {
                (a / scale, b / scale)
            } else {
                (1.0, 0.0)
            },
            em: scale * 1000.0,
            space: false,
        };
        let code = glyph.char_code();
        let named = glyph.as_unicode();
        let blank = match &named {
            Some(BfString::Char(c)) => c.is_whitespace(),
            Some(BfString::String(s)) => s.chars().all(char::is_whitespace),
            None => code == 0x20,
        };
        next.space = blank;
        self.separate(&next);
        let before = self.text.len();
        match named {
            Some(BfString::Char(c)) => self.text.push(c),
            Some(BfString::String(s)) => self.text.push_str(&s),
            None => {}
        }
        self.glyphs += 1;
        if self.text[before..].chars().all(stands_for_nothing) {
            self.unmapped += 1;
            // Fonts without the mapping mostly keep ASCII codes, so the code
            // is the best guess. It stays counted as unmapped.
            self.text.truncate(before);
            self.text.push(match code {
                0x20..=0x7e => code as u8 as char,
                _ => char::REPLACEMENT_CHARACTER,
            });
        }
        self.last = Some(next);
    }
}

/// A character that names nothing: a font's own private codes, and the
/// values writers use for "unknown".
fn stands_for_nothing(c: char) -> bool {
    matches!(c, '\0' | char::REPLACEMENT_CHARACTER | '\u{E000}'..='\u{F8FF}' | '\u{F0000}'..)
}

impl<'a> Device<'a> for Layer {
    fn draw_glyph_run(&mut self, run: &GlyphRun<'_, 'a>, props: DrawProps<'a>, mode: &DrawMode) {
        if std::mem::take(&mut self.placing) {
            let first = run.glyphs().first();
            self.place = first.map(|g| {
                let [.., x, y] = (props.transform * g.transform()).as_coeffs();
                Point::new(x, y)
            });
            return;
        }
        match mode {
            DrawMode::Stroke(_) if self.filled.take() == Some(Run::of(run, &props)) => return,
            DrawMode::Fill(_) => self.filled = Some(Run::of(run, &props)),
            _ => self.filled = None,
        }
        for g in run.glyphs() {
            if self.full() {
                return;
            }
            self.write(g, props.transform * g.transform());
        }
    }

    fn draw_path(&mut self, _: &BezPath, _: DrawProps<'a>, _: &DrawMode) {}
    fn push_clip_path(&mut self, _: &ClipPath) {}
    fn push_clip_rect(&mut self, _: &Rect) {}
    fn push_transparency_group(
        &mut self,
        _: f32,
        _: Option<SoftMask<'a>>,
        _: BlendMode,
        _: bool,
        _: bool,
    ) {
    }
    fn draw_image(&mut self, _: Image<'a, '_>, _: ImageDrawProps<'a>) {}
    fn pop_clip(&mut self) {}
    fn pop_transparency_group(&mut self) {}
    fn draw_rect(&mut self, _: &Rect, _: DrawProps<'a>, _: &DrawMode) {
        self.placing = true;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pdf::frame;
    use crate::synth;
    use std::cell::Cell;
    use std::io::{Read, Seek};

    thread_local! {
        /// Pages to read before one panics.
        static PANIC_AFTER: Cell<Option<u32>> = const { Cell::new(None) };
    }

    pub(super) fn before_page() {
        match PANIC_AFTER.get() {
            Some(0) => {
                PANIC_AFTER.set(None);
                panic!("injected");
            }
            n => PANIC_AFTER.set(n.map(|n| n - 1)),
        }
    }

    #[test]
    fn a_page_the_library_panics_on_is_the_only_one_lost() {
        PANIC_AFTER.set(Some(1));
        let mut file = tempfile::tempfile().unwrap();
        let mut answer = Answer::new(file.try_clone().unwrap(), 1 << 20);
        read(synth::pdf(&["ONE", "TWO", "THREE"]), &mut answer);
        let mut out = Vec::new();
        file.rewind().unwrap();
        file.read_to_end(&mut out).unwrap();
        let has = |text: &str| out.windows(text.len()).any(|w| w == text.as_bytes());
        assert!(has("ONE") && !has("TWO") && has("THREE"));
        // One frame between the pages read, and the last.
        let after = out.windows(3).position(|w| w == b"ONE").unwrap() + 3;
        assert_eq!(out[after], frame::FAILED);
        assert_eq!(out.last(), Some(&frame::DONE));
    }
}
