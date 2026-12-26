# Notes from the designer

## The six

**recipes-2, the old cookbook.** A red cloth cover with a snapshot pasted on it, then a contents page by course. What a person wrote is in blue ink by hand; what a printer set (amounts, times) is in book type. The steps are handwritten too, and large, because they are read from a metre away. A recipe with no photo is simply a line in the contents.

**recipes-3, the magazine.** The newest recipe is the cover story: a pink block against one big picture, no margins. The rest are tiles edge to edge, and one with no photo becomes a green page carrying its own story. Opened, there are four blocks: pink for the title, picture, green for what you need, white for what to do.

**shopping-2, for the shop.** Lemon cards with green shelf labels, one for each aisle. The thing to find is the biggest word, how many is next, and the tick is large and under the right thumb. What is in the basket shrinks to one thin line, so the list gets shorter as you go.

**shopping-3, calm.** No cards and no bars: one hanging column for how many, one for what, a rule between aisles, one blue. On a wide screen the title stands alone on the left.

**chores-2, for children.** Face and name are the biggest things in each block, so a child finds their own before reading. A finished chore does not fade: it turns gold and says "Well done!", so a block fills with colour as the day goes on.

**chores-3, the wall.** Grouped by day, not by person, because "what is left today" is the question. Each line is face, name, then the chore as large as the format goes, on black. Finished ones drop to small lines under the day. Ticks are on the left, away from the add button.

## What the format could not say, most wanted first

1. **Only some of them.** The wall should show today's chores huge and Saturday's as a small strip, or not at all. I can only treat every group alike. Add `only: {"day": "Today"}` to `each` (and `not`), and `take: 3` for so many and no more. With `skip`, `take` gives a magazine two big and the rest small.
2. **A person's own colour.** Lucy's block should be Lucy's purple, all of it. Only the small circle has her colour. Add `fill: "person"`: the colour of the member in this group or field, with words kept readable as in `strong`.
3. **Large reading words.** Steps read from a metre need about 22 to 26 px in the *words* voice. Above `body` there are only title voices, so recipes-3 shouts its method in heavy poster type. Add `as: "large"`.
4. **Something bigger than `display`.** Across a kitchen, 57 px is not much; a cover title wants it too. Add `as: "huge"`, about twice `display`, shrinking to fit its box. `person` needs a size 5 or 6 as well.
5. **Where the add button goes.** On the phone it covers a tick at the right edge until you scroll (shopping-2). Add `add: "left"`, `"right"` or `"bar"` to the look.
6. **How far each group has got.** "2 left" beside each child, or gold when all are done. Let `progress` count only its own group inside `head`, and add `as: "left"`.
7. **Columns that stay columns.** An empty amount vanishes and the name slides left, so each needs a `when` with an empty `column` as `else`. Let `width` hold its place when there is nothing in it.
8. **Words on one line together.** A small amount beside a large name sits too high; I nudged it with `pad`. Add `align: "words"` (the baseline).
9. **Paper in the second colour.** I wanted the whole shopping page lemon. A filled box stops where its contents stop, and white follows. Add `paper: "strong"` and `"second"`. Likewise `tall: true`, for a box at least as high as the screen: the cookbook's cover ends mid-page on a big screen.
10. **Age.** "Much used" is only colour and handwriting here. Add `tilt: 1` or `-1` for a pasted photo, and a paper with a little grain, `"worn"`. A ruled or dotted `line` would help too.
11. **A photo's best part.** Pictures are cropped to the middle; the jug loses its top. This belongs to the photo, not the look: a point to keep in sight.
12. **A bigger place to tap.** A tick is 32 px at most, small for a thumb or a child. Either let a whole row be the tick (`tap: "got"`) or promise in LOOK.md that the area around a tick counts.

## Wrong or unclear in LOOK.md, or drawn wrong

- `over`: words put straight into `in` are not visible (they are drawn behind the picture). They must be inside a `column` or `row`.
- `over`: `wide` inside the picture is ignored without a word. `shape` has to be on the `over` box itself for `wide` to change it.
- `fill: "card"` inside a `strong` or `second` box keeps the outer words: white on a white card, seen in recipes-2. From reading render.mjs, the same goes for `card` and `tint` inside `ink`. This breaks the promise that words can always be read.
- `progress` with `as: "words"` works but is reported as an unknown word; shopping-3 gives that one complaint. Its size also cannot be chosen, because `as` is taken.
- `card` and `groupGap` on a grouped `each` are used in arrange.mjs but are not in LOOK.md. Nor is `pad` as a list of two or four, or `shape` on a column.
- LOOK.md says `when` asks whether a field "has anything in it". It also works on a boolean (unset is "nothing"), which is very useful and should be said.
- `gap` in an `each` with `columns` sets both directions; one for across and one for down would help.
- Rows in `wide` do not say what happens to the narrow box's other settings: they stay, so `pad`, `gap` and `align` must be set again.
- `lines` cuts a sentence in the middle; it is right for lists but worth a warning.

Not checked: opening a recipe that has no photo. The data opens only the pancakes.
