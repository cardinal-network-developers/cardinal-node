# A look

A look says how a shared space appears. It is data, never code. It travels with
the space, and Cardinal draws it on every device. It is written as
JSON, here and in `looks/`, and travels in the base encoding with a number for each
word: `basics/looks.md` of the specification has the numbers, and what a window does
with a look that is broken or missing. The numbers and the words go together
(`src/carry.rs`).

It is a node beside the application's document, and its owner's to give: nobody
else's counts, so whoever joins begins with the look the owner chose. The three
applications there were before that have a kind of their own for it, `look`, with a
text field `look` that holds the JSON, and theirs stay there, since a document that
changed would be another application. A window does not find the difference: Cardinal
says for each space which look counts.

A look that cannot be used is said to the person, and the application's own is used,
or a ready arrangement. A person picks among the application's looks in the window's
menu, for the device it is picked on and no other: a wall and a phone want different
ones. While its owner is alone in it, the pick is everybody's too, so that those who
come later begin with it; with others there, *Use this look for everyone* is asked for
by itself, and only of the owner.
A kind whose things the person may put
in an order of their own has a text field named `order`, which Cardinal writes.

    { "mood": {...}, "home": BOX, "open": { "<kind>": BOX }, "add": "right" }

`add` is where the button for a new one goes: `right`, `left`, or `bar` across the
foot. `home` is the space's first screen. `open` is one thing opened, by its kind; while there is
nothing in it, Cardinal says under it what the button adds.

## Mood

| | |
|---|---|
| `colour` | one colour, `#rrggbb`. Every other tint is worked out from it, so words can always be read on it |
| `second` | another, optional, for `fill: "second"` |
| `paper` | `white`, `cream`, `mist`, `tint` (a breath of the colour), `deep` (the colour itself, dark), `night`, or all of it `strong` or `second` |
| `titles` | the voice of the titles: `plain`, `book`, `round`, `hand`, `poster` |
| `words` | the voice of everything else: `plain`, `book`, `round` |
| `corners` | `square`, `soft`, `round` |
| `air` | `snug`, `easy`, `wide` |

On a device set to dark a light paper is dark: `white`, `cream` and `mist` are
`night`, and `tint` is `deep`. A full colour stays as it was chosen.

## Boxes

Any box may have `pad` (0 to 6, or a list: top and sides, or all four), `gap` (0 to 6), `grow` (true, or a share such as 2),
`fill`, `corners`, `line` (`below`, `above`, `around`, `left`), `lift` (a soft
shadow), `wrap`, `most` (`narrow`, `reading`, `broad`: no wider than), `align`
(across: `start`, `centre`, `end`, `stretch`, or `words`: their words on one line), `spread` (along: `start`,
`centre`, `end`, `apart`), `width` (a share of the row, in twelfths, kept when there is nothing in it),
`tall` (at least as high as the screen), `tap` with `does` ([below](#a-tap-that-ticks)), and
`dim` (the name of a boolean field: faded when it is set, words only as far as they can still be read).

`wide: {...}` replaces any of a box's settings on a wide screen, the kind of box
included. A box with `on: "wide"` or `on: "narrow"` is only there.

`fill`: `card`, `tint`, `strong` (the colour), `second`, `ink`, `person` (the
colour of the member it is about, which is told from the name they give
themselves, so it is the same for everyone and stays), `none`. Words on any of them can be read.

| Box | What it is |
|---|---|
| `{"column": [..]}` `{"row": [..]}` | boxes under, or beside, each other |
| `{"over": PICTURE, "in": [..], "at": "bottom"}` | boxes on top of a picture, which is darkened just enough. `at`: `top`, `centre`, `bottom` |
| `{"picture": "field", "shape": ..}` | `wide`, `banner`, `square`, `tall`, `circle`, `fill`. `"else"`: a box for when there is none; without it, nothing. A file that is no picture shows that `else`, or its name |
| `{"text": "field", "as": ..}` | `huge`, `display`, `title`, `heading`, `large`, `body`, `small`, `tiny`. `before`, `after`: words around it. `lines`: at most so many. `ink`: `soft`, `colour`. `strike`: a boolean field that crosses it out. `italic`, `strong`: true. `unit`: `minutes` turns the number 150 into 2 h 30 min; `clock` says the hour of a time, `both` its day and hour. Without, a time is its day. A day and a time are said for whoever reads |
| `{"say": "words", "as": ..}` | words of the look's own |
| `{"pill": "field"}` | a small rounded label |
| `{"person": "field", "as": "face"}` | a member: `face`, `name` or `both`. `size`: 1 to 5 |
| `{"people": true}` | everyone the space is shared with |
| `{"tick": "field"}` | a boolean, to tap. `size`: 1 to 3 |
| `{"space": "name"}` | the space's name, with `as` as text has |
| `{"progress": "field", "of": "kind"}` | how many of them are set. `as`: `bar`, `ring`, `words` (2 of 10), `left` (8 left), with `size` a text's `as`. In a group's `head`, that group's |
| `{"count": "kind", "after": " left"}` | how many there are, 0 too. `only` and `not`, as a list has them; `before`, `after`, and `as` as text has. In a group's `head`, that group's |
| `{"first": "kind", "show": BOX}` | the first one of a kind, in the order of its list, drawn so; `skip: 1` leaves it out of the list |
| `{"each": "kind", "show": BOX}` | all of a kind under this one: in a thing, those in that thing. `columns` (1 to 6: at most so many beside each other, fewer where they do not fit), `numbers`: true, `sort`: a field, `down`: true, the highest first, or without `sort` the newest, `skip`: leave out the first so many as they then stand, `done` and `then`, `only` and `not`: `{"day": "Dinner"}`, one field each, and of a day or a time `past`, `today` or `ahead`, `take`: at most so many, `filter`: the fields the person may narrow it by ([below](#narrowing-a-list)). While the space has none, the first list on its first screen says how to begin |
| `{"each": .., "group": "field", "head": BOX}` | the same in groups; `head` is drawn above each, where `{"group": true, "as": ..}` is the group's name and `person` works on it. Groups come as their first things were added; those of a day or a time by the day, with `down` the latest first; those of a field with choices as the choices stand; and what is in no group comes last, with no head. `side`: true sets the groups beside each other, as many as fit, four at most. `card`: what is around each (`pad`, `fill`, `corners`, `line`, `lift`). `groupGap` |
| `{"when": "field", "show": BOX, "else": BOX}` | one or the other, by whether the field has anything in it, or is set; or, with a kind's name, whether there are any of that kind here |
| `{"fold": "The whole pattern", "show": BOX}` | a line of the look's own that is tapped to open what is behind it, with `as`, `ink`, `strong` and `italic` as words have. It is shut until then, and stays as the person left it |

Fields every thing has without asking: `by`, who made it.

## What moves, and where it stops

A look says what is shown, where, and how. **It never works anything out, and it
never changes anything.** Anything that has to do either is a program.

It may choose, for a list, from this and nothing more:

| | |
|---|---|
| order | `sort` by one field, or as added, either way round with `down`. What has nothing in the field is last. The person may drag things into their own order, where there is neither |
| groups | `group` by one field, a time by its day |
| which ones | `only`, `not`: a field is this, or is set; a day is past, today or ahead. `take`, `skip` |
| what to narrow by | `filter`: up to four fields. The person narrows, never the look |
| finished ones | `done`: a boolean field, with `then`: `stay`, `last` (sink to the end), `fold` (behind one line: "3 done", tapped to open), `away` (as fold, for the whole list, at its foot) |
| counts | `progress`: how many are set, of how many; `count`: how many there are |
| one or the other | `when`: by whether one field is set, or there are any of a kind |

**What the person can do is Cardinal's, the same in every look**, and no look
says or changes it: tap a tick, tap a line for the sheet with all of it (or to
open it, where the look has a screen for its kind), add, drag, swipe to delete, undo,
look for a word, show only one group; and with the whole of it, share, send a copy,
make a copy, rename, delete or leave. In a list with ticks, typing
the name of something finished offers it again, unticked: "Bananas" is
typed once and comes back each week. "Clear finished" is offered only where
finished things stay in view (`then` is `stay` or `last`). Where they are put
away (`fold`, `away`) nothing is in the way, and clearing would make the list
forget what comes back each week. One finished thing can still be deleted like
any other. A boolean that no tick of the look shows is a switch on the sheet, and stays when
a thing is started again. What each person has folded or picked is remembered on their device
and is not shared.

## A tap that ticks

`"tap": "done"`, a boolean field, makes all of a box the tick: a whole band
across a phone, for whoever has their hands full. Without more it ticks that one
thing, or takes the tick back. With `does` it goes on from there, by the order the
things have:

| `does` | |
|---|---|
| `back` | the one before this is not done after all. It is there whatever a wrong tap did last |
| `here` | the person is at this one: all before it is done, and it and all after it is not. It is for what was begun elsewhere |
| `past` | on to what comes after what goes round |

Two things hold for every tick, however it is made, and undo takes back all that one
tap did.

**What goes round.** Some work has no number: these four rows, over and over, until it
is long enough. Things of a kind with the integer fields `loop`, `lap` and `laps`, and
the booleans `over` and `done`, go round together where they have the same number in
`loop`. Each says in `lap` how often it was done, and a tick adds one. Which time round
it is, and what is still to do in it, is worked out from all of them, and a look is
given `done` and `lap` as if they stood there: whether it is done this time, and which
time it is. So a tick writes one thing, and a round that ends on two devices at once
ends once. Only the person can say when it is enough: `past`, which writes `over`.
`laps`, about how often, is what somebody expected. `progress` counts each time round.

**What is done together.** Where a thing and the things in it have a boolean field of
one name, it is done with the last of them, and a whole that is unticked gives its
last part back. One tap on the whole does it too. In what goes round, a part may have
a `lap` of its own. Where the thing they are all in has the boolean `whole`, and it is
set, only wholes are ticked. It is a setting, and no tick.

## Narrowing a list

    { "each": "recipe", "filter": ["course", {"text": "minutes", "unit": "minutes"}, "from"], "show": BOX }

The look names the fields and nothing more; it cannot say which choices there
are, set one, or know that one is set. Cardinal tells the choices from what is
in the list, by the field's type:

| Field | Choices |
|---|---|
| text | what is in it, where something in it repeats; twelve at most. Of one with choices, those that are in it, in their order |
| a member, or `by` | their faces and names |
| a number | "Up to 30 min": at most five steps that tell some from others |
| a boolean | one, by the field's name: those where it is set |

They stand above the list: of one field, its choices; of more, a word for each,
which opens its choices. Tapped again, a choice is gone. Two fields narrow
together, and the second offers only what the first leaves. A field that would
tell nothing apart is not offered, and neither is any while there are fewer than six
things. Looking for a word looks through all of them, and a thing just added is always
seen. What is narrowed is this person's, on this device, until they close the space,
so that nobody wonders next week where the rest is.

**What is left out, on purpose:** sums and arithmetic, words put together from
fields by a rule, one condition inside another's test, comparing two fields, anything
that looks at the clock but to say a date or whether a day is past, today or ahead, anything that happens by itself, a
view that uses another view by name, and any name a look could give to a value.
So there is nothing to build with: a look is a finite tree, walked once over
the things in the space, and drawing it takes a time known beforehand. A look
is at most 32 KiB, 16 boxes deep and 500 boxes in all; a larger one is refused.
A field that holds a list cannot be shown yet.

**The test for a new wish:** can it be said as one word in the table above, and does
it show only what somebody typed or tapped? If not, it belongs to a program.
"Hide what is done" is a word. "Every other Saturday it is Sam's turn" is a
program.

## Ready arrangements

`{"arrange": "gallery", "of": "recipe", "picture": "photo", "title": "name", "small": ["minutes"]}`.
These are boxes too, written by us: `gallery`, `checklist`, `people`, which take a
`filter`, and, for one thing opened, `page`.

A space whose owner gave it no look, of an application this version does not know,
is arranged from its document alone (`guess`): a gallery where its things have a
picture, a checklist where they have a tick, else cards; and one thing as a page
with its facts, its words and what is in it. Its colour is told from the
application's name.
