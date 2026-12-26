"""For the drives of Apps: spaces like those that programs of their own keep,
made up. The applications have the kinds and fields that the programs of the
suite gave theirs; what is in them was thought of here. No space of theirs
brings a look, and two of the applications are never shared."""
from people import share


def kind(number, name, within, *fields):
    """A field is its key, its name and its type, `*` after that for a list."""
    return {"kind": number, "name": name, "within": within,
            "fields": [{"key": k, "name": n, "type": t.rstrip("*"), "list": t.endswith("*")} for k, n, t in fields]}


def app(name, sentence, *kinds, shared=True):
    return {"name": name, "sentence": sentence, "words": f"{name} keeps what its kinds say.\n", "kinds": list(kinds), "shared": shared}


MAIL = app("Mail", "Letters with the people you choose, kept together as threads",
           kind(1, "correspondence", [0], (1, "title", "text")),
           kind(2, "message", [0], (1, "text", "text"), (3, "in reply to", "node"), (5, "files", "file*"), (6, "file names", "text*"), (7, "file types", "text*")),
           kind(3, "heading", [2], (1, "subject", "text")),
           kind(4, "brought in", [0], (1, "who", "member"), (2, "asked by", "member"), (3, "asking", "record"), (4, "name", "text")))
MAIL_PRIVATE = app("Mail private", "What is yours alone in Mail: what you have read and done, and your drafts",
                   kind(1, "settings", [0], (1, "people between", "integer")),
                   kind(2, "thread", [0], (1, "correspondence", "bytes"), (2, "letter", "bytes"), (3, "read", "bytes*"), (4, "done", "boolean"), (5, "archived", "boolean")),
                   kind(3, "draft", [0], (1, "correspondence", "bytes"), (2, "subject", "text"), (3, "body", "text")), shared=False)
FAMILY = app("Family", "Posts, pictures and replies among the people closest to you",
             kind(1, "circle", [0], (1, "title", "text")), kind(2, "post", [0], (1, "text", "text")), kind(3, "reply", [2], (1, "text", "text")),
             kind(6, "heart", [2, 3]), kind(7, "named", [0], (1, "who", "member"), (2, "name", "text")))
FAMILY_PRIVATE = app("Family private", "What is yours alone in Family: the posts and replies you have seen",
                     kind(1, "yours", [0]), kind(2, "seen", [0], (1, "circle", "bytes"), (2, "post", "bytes"), (3, "seen", "bytes*")), shared=False)
PHOTOS = app("Photos", "Albums of pictures and videos, kept with the people you choose",
             kind(1, "collection", [0], (1, "title", "text"), (2, "zone", "text")), kind(2, "album", [0], (1, "title", "text"), (2, "note", "text"), (3, "cover", "node")),
             kind(3, "picture", [0], (1, "file", "file"), (2, "preview", "file"), (3, "type", "text"), (7, "taken", "text"), (9, "caption", "text")),
             kind(4, "in album", [3], (1, "album", "node"), (2, "place", "integer")))
CALENDAR = app("Calendar", "Calendars shared with the people you choose, with a gallery from Photos",
               kind(1, "calendar", [0], (1, "name", "text"), (3, "zone", "text")),
               kind(2, "event", [0], (1, "title", "text"), (2, "start", "text"), (3, "end", "text"), (6, "location", "text"), (7, "notes", "text")))

SUBJECTS = ["Trip to the lake", "The fence", "Choir on Thursdays", "Recipes for the fair", "Your old bicycle", "Rent of the hall", "Seeds to swap", "Lost umbrella",
            "Book for Carl", "The well", "Grandma's chair", "Moving day", "Piano lessons", "A walk on Sunday", "The new teacher", "Honey", "Tickets", "Apple trees",
            "Chess by letter", "The leaking roof", "Spare keys", "Harvest supper", "Wool", "The neighbours' dog", "Photographs of the bridge", "Winter tyres",
            "Bread oven", "Old maps", "The boat", "Curtains"]


def keep(person, others=(), circles=30, together=2):
    """Puts such spaces with somebody: `circles` of Mail, the first `together`
    of them shared with the others, and one of each of the rest."""
    by = None
    for n, subject in enumerate(SUBJECTS[:circles]):
        letter = {"kind": "message", "text": f"About this: {subject.lower()}. Write when you can.", "in": [{"kind": "heading", "subject": subject}]}
        data = {"name": subject, "nodes": [{"kind": "correspondence", "title": subject}, letter]}
        by, _ = share(person, others if n < together else (), MAIL, data, by=by)
    share(person, (), MAIL_PRIVATE, {"name": "Mail: yours alone", "nodes": [{"kind": "draft", "subject": "Curtains", "body": "Blue, or green?"}]})
    share(person, others, FAMILY, {"name": "The cousins", "nodes": [{"kind": "circle", "title": "The cousins"}, {"kind": "post", "text": "We saw a heron."}]})
    share(person, (), FAMILY_PRIVATE, {"name": "Family: yours alone", "nodes": [{"kind": "yours"}]})
    share(person, (), PHOTOS, {"name": "Summer pictures", "nodes": [{"kind": "album", "title": "The bridge"}]})
    share(person, (), CALENDAR, {"name": "Shifts", "nodes": [{"kind": "calendar", "name": "Shifts"}, {"kind": "event", "title": "Early shift", "start": "2027-01-04T06:00"}]})
