"""Three applications Cardinal does not know, made up for the drives: what is
in them is drawn by the arrangement that is ready for any (`guess` in
node/crates/look)."""
import datetime


def kind(number, name, within, *fields):
    return {"kind": number, "name": name, "within": [within],
            "fields": [{"key": i + 1, "name": n, "type": t, "choices": c} for i, (n, t, *c) in enumerate(fields)]}


def day(text):
    return int(datetime.datetime.fromisoformat(text + "T12:00").timestamp() * 1000)


EATING = {
    "name": "Eating out", "sentence": "Places to eat, and what they were like.", "words": "A place is somewhere to eat.\n",
    "kinds": [kind(1, "place", 0, ("name", "text"), ("photo", "file"), ("town", "text"), ("what we had", "text"), ("price", "integer"),
                   ("last there", "time"), ("again", "boolean"), ("found by", "member"))]}
EATEN = {"name": "Where we ate", "nodes": [
    {"kind": "place", "name": n, "photo": f, "town": t, "what we had": w, "price": p, "last there": day(d), "again": a, "found by": b}
    for n, f, t, w, p, d, a, b in [
        ("The Brass Ladle", "stew-0.jpg", "Harrow", "The beef stew, twice. Ask for the table by the stove, and leave room for bread.", 24, "2026-11-14", True, "Ben"),
        ("Fishwife", "salmon-0.jpg", "Port Ellery", "Salmon with dill potatoes.", 31, "2026-10-03", True, "Ana"),
        ("Da Rosa", "lasagne-0.jpg", "Harrow", "Lasagne for four that would have fed six.", 19, "2026-09-20", None, "Ana"),
        ("Corner Table", None, "Milton", "Only looked in at the window so far.", None, "2026-08-08", None, "Ben"),
        ("Pie & Pint", "pie-2.jpg", "Milton", "Apple pie, still warm.", 9, "2026-06-01", True, "Ben")]]}

TRIPS = {
    "name": "Trips", "sentence": "Where we are going, and what goes along.", "words": "A trip is somewhere to go. In it is what to pack, and the stops on the way.\n",
    "kinds": [kind(1, "trip", 0, ("name", "text"), ("where", "text"), ("leaving", "time"), ("nights", "integer"), ("miles", "integer"), ("notes", "text"), ("driving", "member")),
              kind(2, "thing to pack", 1, ("what", "text"), ("packed", "boolean"), ("who", "member")),
              kind(3, "stop", 1, ("place", "text"), ("why", "text"))]}
TRAVELLED = {"name": "Trips this year", "nodes": [
    {"kind": "trip", "name": "The lake house", "where": "Lake Ansel", "leaving": day("2027-01-02"), "nights": 6, "miles": 214, "driving": "Ana",
     "notes": "The key is under the second flowerpot. The road past the mill is closed until noon on Saturday, so leave late or go round by the bridge.",
     "in": [{"kind": "thing to pack", "what": w, "packed": p, "who": o} for w, p, o in
            [("Sleeping bags", True, "Ben"), ("The green lantern", None, "Ana"), ("Coffee, and the pot for it", None, "Ben"), ("Board games", True, "Ana")]] +
           [{"kind": "stop", "place": p, "why": w} for p, w in [("Milton", "Fuel, and pie"), ("The old bridge", "It is on the way and worth ten minutes")]]},
    {"kind": "trip", "name": "Grandma's birthday", "where": "Harrow", "leaving": day("2027-03-12"), "nights": 2, "miles": 48, "driving": "Ben"},
    {"kind": "trip", "name": "Camping with the cousins", "where": "Fern Hollow", "leaving": day("2027-06-18"), "nights": 3, "miles": 97}]}

# every kind of field there is, and a kind that has no words at all
HOUSE = {
    "name": "House", "sentence": "What has to be paid, and what the meter said.", "words": "A bill is something to pay.\n",
    "kinds": [kind(1, "bill", 0, ("name", "text"), ("due", "day"), ("how", "text", "Card", "Cash", "Transfer"), ("paid", "boolean"),
                   ("every month", "boolean"), ("paper", "file"), ("note", "text")),
              kind(2, "reading", 0, ("when", "time"), ("units", "integer"))]}
