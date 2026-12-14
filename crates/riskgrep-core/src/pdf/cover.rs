//! How much of a page its images cover, as far as they can be seen: on a coarse
//! grid, so that images over each other count once and any number of them takes
//! the same memory.

use hayro_interpret::kurbo::{Affine, Point, Rect};

/// Rows of the grid, and cells of a row.
const N: usize = 64;

/// The space an image fills before any matrix.
pub const UNIT: Rect = Rect::new(0.0, 0.0, 1.0, 1.0);

/// The cells of `frame` of which the middle is covered.
#[derive(Clone)]
pub struct Cover {
    frame: Rect,
    rows: [u64; N],
}

impl Cover {
    pub fn new(frame: Rect) -> Cover {
        Cover {
            frame,
            rows: [0; N],
        }
    }

    pub fn is_empty(&self) -> bool {
        self.rows == [0; N]
    }

    pub fn percent(&self) -> f64 {
        let cells: u32 = self.rows.iter().map(|r| r.count_ones()).sum();
        f64::from(cells) * 100.0 / (N * N) as f64
    }

    /// An image drawn with `matrix`, of which only what is in `clip` shows.
    pub fn image(&mut self, matrix: Affine, clip: Rect) {
        self.add(matrix, clip, UNIT, |p| UNIT.contains(p));
    }

    /// What a form drawn with `matrix` covers.
    pub fn form(&mut self, matrix: Affine, clip: Rect, form: &Cover) {
        self.add(matrix, clip, form.frame, |p| form.covers(p));
    }

    fn cell(&self) -> (f64, f64) {
        let n = N as f64;
        (self.frame.width() / n, self.frame.height() / n)
    }

    fn covers(&self, p: Point) -> bool {
        let (w, h) = self.cell();
        let at = |d: f64| (0.0..N as f64).contains(&d).then_some(d as usize);
        let column = at((p.x - self.frame.x0) / w);
        let row = at((p.y - self.frame.y0) / h);
        matches!((row, column), (Some(r), Some(c)) if self.rows[r] & (1 << c) != 0)
    }

    /// Cover what `has` says of points in `bounds`, the space before `matrix`.
    fn add(&mut self, matrix: Affine, clip: Rect, bounds: Rect, has: impl Fn(Point) -> bool) {
        let seen = matrix.transform_rect_bbox(bounds);
        let seen = seen.intersect(clip).intersect(self.frame);
        if seen.width() <= 0.0 || seen.height() <= 0.0 {
            return;
        }
        let back = matrix.inverse();
        let (w, h) = self.cell();
        let (x0, y0) = (self.frame.x0, self.frame.y0);
        // The cells whose middle is in between.
        let cells = |from: f64, to: f64| {
            let first = (from - 0.5).ceil().max(0.0) as usize;
            first..((to - 0.5).floor() + 1.0).clamp(0.0, N as f64) as usize
        };
        for row in cells((seen.y0 - y0) / h, (seen.y1 - y0) / h) {
            for column in cells((seen.x0 - x0) / w, (seen.x1 - x0) / w) {
                let middle =
                    Point::new(x0 + (column as f64 + 0.5) * w, y0 + (row as f64 + 0.5) * h);
                let bit = 1 << column;
                if self.rows[row] & bit == 0 && has(back * middle) {
                    self.rows[row] |= bit;
                }
            }
        }
    }
}
