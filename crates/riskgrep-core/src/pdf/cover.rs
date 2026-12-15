//! How much of a page its images cover. Each counts as the upright rectangle
//! around what can be seen of it, however it is turned, so that it takes a few
//! steps whatever its shape and there can be any number of them.

use hayro_interpret::kurbo::Rect;

/// Rows of the grid on a page, and cells of a row.
const N: usize = 64;

/// The cells of a page that an image touches.
pub struct Cover {
    page: Rect,
    rows: [u64; N],
}

impl Cover {
    pub fn new(page: Rect) -> Cover {
        Cover { page, rows: [0; N] }
    }

    pub fn percent(&self) -> f64 {
        let cells: u32 = self.rows.iter().map(|r| r.count_ones()).sum();
        f64::from(cells) * 100.0 / (N * N) as f64
    }

    pub fn add(&mut self, image: Rect) {
        let page = self.page;
        let seen = image.intersect(page);
        if seen.is_zero_area() {
            return;
        }
        // The first cell and the one after the last. A cell of which only the
        // edge is touched, give or take a rounding error, is not one.
        let cells = |from: f64, to: f64, size: f64| {
            let at = |d: f64| d / size * N as f64;
            let first = ((at(from) + 1e-6) as usize).min(N - 1);
            (first, ((at(to) - 1e-6).ceil() as usize).clamp(first + 1, N))
        };
        let (left, right) = cells(seen.x0 - page.x0, seen.x1 - page.x0, page.width());
        let (top, bottom) = cells(seen.y0 - page.y0, seen.y1 - page.y0, page.height());
        let bits = (u64::MAX >> (N - (right - left))) << left;
        self.rows[top..bottom].iter_mut().for_each(|r| *r |= bits);
    }
}

/// The images of a form, in its own space.
#[derive(Default)]
pub struct Images(Vec<Rect>);

impl Images {
    /// As many are kept apart.
    const MAX: usize = 32;

    pub fn add(&mut self, image: Rect) {
        if image.is_zero_area() || self.0.iter().any(|r| r.union(image) == *r) {
            return;
        }
        let last = match self.0.len() {
            Self::MAX => self.0.pop().map_or(image, |r| r.union(image)),
            _ => image,
        };
        self.0.push(last);
    }

    pub fn all(&self) -> &[Rect] {
        &self.0
    }
}
