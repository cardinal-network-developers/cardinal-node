//! All the arithmetic of colours. A look gives one colour, or two; the rest is
//! worked out here in OKLCH, where equal steps look equal, and any colour words
//! are given goes through [`readable`], so there is no way to write a look
//! whose words cannot be read.

use crate::screen::Colour;

/// What words must have against what they stand on (WCAG 2, AA).
pub const WORDS: f64 = 4.5;
/// What the edge of a control must have.
pub const EDGES: f64 = 3.0;

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Rgb(pub u8, pub u8, pub u8);

pub const WHITE: Rgb = Rgb(255, 255, 255);
pub const BLACK: Rgb = Rgb(0, 0, 0);

impl Rgb {
    pub fn opaque(self) -> Colour {
        self.with(1.0)
    }

    pub fn with(self, alpha: f32) -> Colour {
        let a = (alpha.clamp(0.0, 1.0) * 255.0).round() as u32;
        a << 24 | (self.0 as u32) << 16 | (self.1 as u32) << 8 | self.2 as u32
    }

    pub fn of(c: Colour) -> Rgb {
        Rgb((c >> 16) as u8, (c >> 8) as u8, c as u8)
    }

    /// `#rrggbb`, and nothing else.
    pub fn parse(s: &str) -> Option<Rgb> {
        let h = s.strip_prefix('#')?;
        if h.len() != 6 || !h.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        let at = |i: usize| u8::from_str_radix(&h[i..i + 2], 16).ok();
        Some(Rgb(at(0)?, at(2)?, at(4)?))
    }

    fn linear(self) -> [f64; 3] {
        [self.0, self.1, self.2].map(|v| {
            let v = v as f64 / 255.0;
            if v <= 0.04045 {
                v / 12.92
            } else {
                ((v + 0.055) / 1.055).powf(2.4)
            }
        })
    }

    fn from_linear(v: [f64; 3]) -> Rgb {
        let [r, g, b] = v.map(|v| {
            let v = v.clamp(0.0, 1.0);
            let v = if v <= 0.0031308 {
                v * 12.92
            } else {
                1.055 * v.powf(1.0 / 2.4) - 0.055
            };
            (v * 255.0).round() as u8
        });
        Rgb(r, g, b)
    }

    fn lab(self) -> [f64; 3] {
        let [r, g, b] = self.linear();
        let l = (0.4122214708 * r + 0.5363325363 * g + 0.0514459929 * b).cbrt();
        let m = (0.2119034982 * r + 0.6806995451 * g + 0.1073969566 * b).cbrt();
        let s = (0.0883024619 * r + 0.2817188376 * g + 0.6299787005 * b).cbrt();
        [
            0.2104542553 * l + 0.7936177850 * m - 0.0040720468 * s,
            1.9779984951 * l - 2.4285922050 * m + 0.4505937099 * s,
            0.0259040371 * l + 0.7827717662 * m - 0.8086757660 * s,
        ]
    }

    fn from_lab([l, a, b]: [f64; 3]) -> Rgb {
        let x = (l + 0.3963377774 * a + 0.2158037573 * b).powi(3);
        let y = (l - 0.1055613458 * a - 0.0638541728 * b).powi(3);
        let z = (l - 0.0894841775 * a - 1.2914855480 * b).powi(3);
        Rgb::from_linear([
            4.0767416621 * x - 3.3077115913 * y + 0.2309699292 * z,
            -1.2684380046 * x + 2.6097574011 * y - 0.3413193965 * z,
            -0.0041960863 * x - 0.7034186147 * y + 1.7076147010 * z,
        ])
    }

    /// Lightness, strength and hue changed by `f`.
    pub fn lch(self, f: impl Fn(f64, f64, f64) -> (f64, f64, f64)) -> Rgb {
        let [l, a, b] = self.lab();
        let (l, c, h) = f(l, a.hypot(b), b.atan2(a));
        Rgb::from_lab([l, c * h.cos(), c * h.sin()])
    }

    pub fn luminance(self) -> f64 {
        let [r, g, b] = self.linear();
        0.2126 * r + 0.7152 * g + 0.0722 * b
    }
}

/// So much of `a`, the rest `b`.
pub fn mix(a: Rgb, b: Rgb, part: f64) -> Rgb {
    let (a, b) = (a.lab(), b.lab());
    Rgb::from_lab([0, 1, 2].map(|i| a[i] * part + b[i] * (1.0 - part)))
}

pub fn contrast(a: Rgb, b: Rgb) -> f64 {
    let (a, b) = (a.luminance() + 0.05, b.luminance() + 0.05);
    a.max(b) / a.min(b)
}

/// `ink`, moved no further than it must be to have `want` against `on`: towards
/// white or black, whichever is further from `on`. One of those two has 4.58
/// against any colour there is, so this always ends with a readable one.
pub fn readable(ink: Rgb, on: Rgb, want: f64) -> Rgb {
    let end = if contrast(WHITE, on) > contrast(BLACK, on) {
        WHITE
    } else {
        BLACK
    };
    (0..=20)
        .map(|i| mix(end, ink, i as f64 / 20.0))
        .find(|c| contrast(*c, on) >= want)
        .unwrap_or(end)
}

/// The faintest `ink` that can still be read on `on`: for what is finished.
pub fn faintest(ink: Rgb, on: Rgb) -> Rgb {
    (8..=20)
        .map(|i| mix(ink, on, i as f64 / 20.0))
        .find(|c| contrast(*c, on) >= WORDS)
        .unwrap_or_else(|| readable(ink, on, WORDS))
}

/// A colour to put words on, and the words' colour. White on a middling colour
/// is what people choose, so where it only just fails the colour is darkened
/// until it does not; a lighter one gets dark words.
pub fn fitted(fill: Rgb) -> (Rgb, Rgb) {
    let light = fill.luminance();
    if light > 0.24 {
        return (fill, readable(Rgb(0x1c, 0x1a, 0x17), fill, WORDS));
    }
    let deep = (0..=30)
        .map(|i| fill.lch(|l, c, h| (l - i as f64 * 0.01, c, h)))
        .find(|c| contrast(WHITE, *c) >= WORDS + 0.1)
        .unwrap_or(BLACK);
    (deep, WHITE)
}
