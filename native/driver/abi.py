"""Private SysV call/arena layout of the W8.8 controller. Artifacts retain their RC1 types."""

STAGES = ("pin", "frontend", "semantic", "oir", "mir", "backend", "assemble", "link", "elf", "publish")
STATES = ("Pending", "Running", "Accepted", "Rejected", "Unknown", "Skipped")
WORDS = 80
# Slots 0–3 are native-owned session state. Stage-indexed tables use IDs 1..10.
VERDICT, ACTIVE, LAST, CACHE_MATCH = range(4)
STATUS = 4
REUSED = 15
TARGET = 26
PROFILE = 36
EXPECTED_KEY = 42
CACHED_KEY = 50
SYMBOLS = {"dInit": 2, "dNext": 0, "dFinish": 3, "dReuse": 1, "dHosted": 4}
