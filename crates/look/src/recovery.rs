//! Whether something typed into a space is somebody's 24 recovery words, of
//! which the window then warns. Nothing here keeps what it is given, or says
//! more of it than yes or no.

use std::collections::HashSet;
use std::sync::OnceLock;

/// How many there are, and how many of them may be mistyped: many things
/// on a shopping list are among those words too.
const WORDS: usize = 24;
const SLIPS: usize = 1;

/// Whether 24 words in a row are recovery words, whatever is written between
/// them, as numbers or commas.
pub fn like_recovery_words(text: &str) -> bool {
    static ALL: OnceLock<HashSet<&str>> = OnceLock::new();
    let all = ALL.get_or_init(|| {
        include_str!("../../crypto/src/bip39/english.txt")
            .split_whitespace()
            .collect()
    });
    let typed: Vec<bool> = text
        .split(|c: char| !c.is_alphabetic())
        .filter(|w| !w.is_empty())
        .map(|w| all.contains(w.to_lowercase().as_str()))
        .collect();
    let mut rows = typed.windows(WORDS);
    rows.any(|row| row.iter().filter(|known| !**known).count() <= SLIPS)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SOME: &str = "abandon ability able about above absent absorb abstract absurd abuse access accident \
                        account accuse achieve acid acoustic acquire across act action actor actress actual";

    #[test]
    fn they_are_known_however_they_are_written_down() {
        assert!(like_recovery_words(SOME));
        assert!(like_recovery_words(
            &SOME.to_uppercase().replace(' ', ",\n")
        ));
        let numbered: Vec<String> = SOME
            .split(' ')
            .enumerate()
            .map(|(i, w)| format!("{}. {w}", i + 1))
            .collect();
        assert!(like_recovery_words(&numbered.join("\n")));
        let within = format!(
            "Mine, for when the phone is lost: {}. Keep safe",
            SOME.replace("absurd", "absrd")
        );
        assert!(like_recovery_words(&within));
    }

    #[test]
    fn a_recipe_is_not_that() {
        let short: Vec<&str> = SOME.split(' ').take(20).collect();
        assert!(!like_recovery_words(&short.join(" ")));
        for text in [
            "",
            "Cream the butter and sugar until pale, beat in the eggs one at a time, then fold in the flour, salt \
             and orange zest with a metal spoon. Bake for 40 minutes, turn out and cool on a rack before the icing.",
            "Milk, bread, butter, rice, salt, sugar, orange, lemon, coffee, cheese, olive oil, garlic, onion, eggs, \
             ham, flour, fish, chicken, honey, tomato, banana, apple, cream, soap, candles, foil, bin bags",
        ] {
            assert!(!like_recovery_words(text), "{text}");
        }
    }
}
