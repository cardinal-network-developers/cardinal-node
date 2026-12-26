//! A photo of a page made easier to read before anything reads it: the light on
//! it evened, and its lines laid straight. A shadow across a page and a page held
//! askew are what a program that reads print fails on. Nothing hangs on it: the
//! page itself stays as it is, and is what the person sees.

/// A picture in shades of grey, 0 for black, row by row.
#[derive(Clone, Debug, PartialEq)]
pub struct Grey {
    pub wide: usize,
    pub high: usize,
    pub is: Vec<u8>,
}

/// How much smaller the light of a page is looked at.
const LIGHT: usize = 8;
/// The most a page is turned, in thirds of a degree.
const MOST_TURN: i32 = 24;

impl Grey {
    fn at(&self, x: isize, y: isize) -> u8 {
        let x = x.clamp(0, self.wide as isize - 1) as usize;
        let y = y.clamp(0, self.high as isize - 1) as usize;
        self.is[y * self.wide + x]
    }

    /// Made smaller, each point the middle of those it stands for.
    fn smaller(&self, by: usize) -> Grey {
        let (wide, high) = (self.wide.div_ceil(by), self.high.div_ceil(by));
        let mut is = Vec::with_capacity(wide * high);
        for y in 0..high {
            for x in 0..wide {
                let (mut sum, mut n) = (0u32, 0u32);
                for v in y * by..((y + 1) * by).min(self.high) {
                    let row = &self.is[v * self.wide..(v + 1) * self.wide];
                    let part = &row[x * by..((x + 1) * by).min(self.wide)];
                    sum += part.iter().map(|p| u32::from(*p)).sum::<u32>();
                    n += part.len() as u32;
                }
                is.push((sum / n.max(1)) as u8);
            }
        }
        Grey { wide, high, is }
    }

    /// Each point from those about it, first along the rows and then down.
    fn about(&self, far: isize, of: impl Fn(&[u8]) -> u8) -> Grey {
        let mut now = self.clone();
        for down in [false, true] {
            let from = now.clone();
            let mut some = Vec::with_capacity(2 * far as usize + 1);
            for y in 0..self.high as isize {
                for x in 0..self.wide as isize {
                    some.clear();
                    some.extend((-far..=far).map(|d| match down {
                        true => from.at(x, y + d),
                        false => from.at(x + d, y),
                    }));
                    now.is[y as usize * self.wide + x as usize] = of(&some);
                }
            }
        }
        now
    }

    /// The point between four, for a place given in 256ths.
    fn between(&self, x: i32, y: i32) -> u32 {
        let (a, b) = ((x & 255) as u32, (y & 255) as u32);
        let side = |n: i32, most: usize| {
            let at = (n >> 8).max(0) as usize;
            (at.min(most - 1), ((n >> 8) + 1).max(0) as usize)
        };
        let (left, right) = side(x, self.wide);
        let (top, end) = side(y, self.high);
        let (right, end) = (right.min(self.wide - 1), end.min(self.high - 1));
        let of = |x: usize, y: usize| u32::from(self.is[y * self.wide + x]);
        let above = of(left, top) * (256 - a) + of(right, top) * a;
        let below = of(left, end) * (256 - a) + of(right, end) * a;
        (above * (256 - b) + below * b) >> 16
    }
}

/// The paper as white everywhere: each point against the light about it.
fn even(p: &Grey) -> Grey {
    let brightest = |s: &[u8]| s.iter().copied().max().unwrap_or(255);
    let middle = |s: &[u8]| {
        let sum: usize = s.iter().map(|p| usize::from(*p)).sum();
        (sum / s.len().max(1)) as u8
    };
    let mut light = p.smaller(LIGHT).about(2, brightest);
    for _ in 0..3 {
        light = light.about(5, middle);
    }
    let mut out = p.clone();
    let place = |n: usize| (n as i32 * 256 + 128) / LIGHT as i32 - 128;
    let mut many = [0usize; 256];
    for y in 0..p.high {
        for x in 0..p.wide {
            let light = light.between(place(x), place(y)).max(1);
            let own = &mut out.is[y * p.wide + x];
            *own = (u32::from(*own) * 255 / light).min(255) as u8;
            many[usize::from(*own)] += 1;
        }
    }
    // from the darkest hundredth to the brightest
    let few = out.is.len() / 100;
    let edge = |mut all: Box<dyn Iterator<Item = usize>>| {
        let mut sum = 0;
        all.find(|n| {
            sum += many[*n];
            sum > few
        })
    };
    let low = edge(Box::new(0..256)).unwrap_or(0);
    let high = edge(Box::new((0..256).rev())).unwrap_or(255);
    if high > low {
        for v in &mut out.is {
            *v = (usize::from(*v).saturating_sub(low) * 255 / (high - low)).min(255) as u8;
        }
    }
    out
}

/// How far the lines of a page fall to the right, as so much down for one along.
/// Seen along its lines, a page is black and white by turns; askew it is grey.
fn falls(p: &Grey) -> f64 {
    let s = p.smaller(3);
    let turn = |third: i32| (f64::from(third) / 3.0).to_radians().tan();
    let room = (s.wide as f64 * turn(MOST_TURN)) as usize + 2;
    let mut best = (0.0, 0);
    // straight first, and then the nearest: it wins where nothing is better
    let mut turns: Vec<i32> = (-MOST_TURN..=MOST_TURN).collect();
    turns.sort_by_key(|t| t.abs());
    for t in turns {
        let by = turn(t);
        let mut rows = vec![0u32; s.high + 2 * room];
        let up: Vec<usize> = (0..s.wide)
            .map(|x| (room as f64 - x as f64 * by).round().max(0.0) as usize)
            .collect();
        for (y, line) in s.is.chunks_exact(s.wide).enumerate() {
            for (v, up) in line.iter().zip(&up) {
                rows[y + up] += u32::from(255 - v);
            }
        }
        let apart = |w: &[u32]| f64::from(w[0].abs_diff(w[1])).powi(2);
        let sharp: f64 = rows.windows(2).map(apart).sum();
        if sharp > best.0 * 1.001 {
            best = (sharp, t);
        }
    }
    turn(best.1)
}

/// Turned so that lines that fall by this much lie level. The page grows, and
/// what comes in at its corners is white.
fn level(p: &Grey, by: f64) -> Grey {
    let turn = by.atan();
    if turn.to_degrees().abs() < 0.5 {
        return p.clone();
    }
    let (sin, cos) = (turn.sin() as f32, turn.cos() as f32);
    let (w, h) = (p.wide as f32, p.high as f32);
    let wide = (w * cos + h * sin.abs()).ceil() as usize;
    let high = (h * cos + w * sin.abs()).ceil() as usize;
    let mut is = Vec::with_capacity(wide * high);
    for y in 0..high {
        for x in 0..wide {
            let (dx, dy) = (x as f32 - wide as f32 / 2.0, y as f32 - high as f32 / 2.0);
            let from = (dx * cos - dy * sin + w / 2.0, dx * sin + dy * cos + h / 2.0);
            let there = from.0 >= 0.0 && from.1 >= 0.0 && from.0 < w && from.1 < h;
            is.push(match there {
                true => p.between((from.0 * 256.0) as i32, (from.1 * 256.0) as i32) as u8,
                false => 255,
            });
        }
    }
    Grey { wide, high, is }
}

/// A page with even light and straight lines.
pub fn cleared(p: &Grey) -> Grey {
    let p = even(p);
    level(&p, falls(&p))
}

/// The same from and to a JPEG that Cardinal made itself. None where it is none.
pub(crate) fn picture(b: &[u8]) -> Option<Vec<u8>> {
    let jpeg = image::ImageFormat::Jpeg;
    let p = image::load_from_memory_with_format(b, jpeg)
        .ok()?
        .to_luma8();
    let p = Grey {
        wide: p.width() as usize,
        high: p.height() as usize,
        is: p.into_raw(),
    };
    if p.is.is_empty() {
        return None;
    }
    let p = cleared(&p);
    let mut out = Vec::new();
    let made = image::codecs::jpeg::JpegEncoder::new_with_quality(&mut out, 88).encode(
        &p.is,
        p.wide as u32,
        p.high as u32,
        image::ExtendedColorType::L8,
    );
    made.ok().map(|()| out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Lines of print, dark from the left, that fall to the right.
    fn page(falls: f64) -> Grey {
        let (wide, high) = (480, 360);
        let mut is = Vec::new();
        for y in 0..high {
            for x in 0..wide {
                let at = y as f64 - x as f64 * falls;
                let ink = at.rem_euclid(24.0) < 8.0
                    && x % 9 < 6
                    && (30..450).contains(&x)
                    && (40..320).contains(&y);
                let light = 90 + x / 4;
                is.push(if ink { light / 4 } else { light } as u8);
            }
        }
        Grey { wide, high, is }
    }

    #[test]
    fn light_is_evened() {
        let p = even(&page(0.0));
        let paper = [(10, 10), (240, 10), (470, 10)].map(|(x, y)| p.at(x, y));
        assert!(paper.iter().all(|v| *v > 220), "{paper:?}");
        // 48 is the first line of print
        let ink = [36, 243, 441].map(|x| p.at(x + 1, 52));
        assert!(ink.iter().all(|v| *v < 90), "{ink:?}");
    }

    #[test]
    fn lines_are_laid_straight() {
        for is in [0.0, 0.07, -0.05] {
            let p = even(&page(is));
            let was = falls(&p);
            assert!((was - is).abs() < 0.008, "{is}: {was}");
            let now = falls(&level(&p, was));
            assert!(now.abs() < 0.008, "{is}: {now}");
        }
    }

    #[test]
    #[ignore = "a measurement"]
    fn how_long() {
        let p = Grey {
            wide: 1800,
            high: 2400,
            is: vec![200; 1800 * 2400],
        };
        let from = std::time::Instant::now();
        let e = even(&p);
        println!("even {:?}", from.elapsed());
        let by = falls(&e);
        println!("falls {:?}", from.elapsed());
        level(&e, by + 0.05);
        println!("level {:?}", from.elapsed());
    }

    #[test]
    fn odd_pictures_do_no_harm() {
        for (wide, high) in [(1, 1), (3, 200), (200, 2)] {
            for v in [0, 128, 255] {
                let is = vec![v; wide * high];
                cleared(&Grey { wide, high, is });
            }
        }
        assert_eq!(picture(b"no picture"), None);
    }
}
