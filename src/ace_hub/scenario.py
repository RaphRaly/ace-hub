"""Scenarios and mandates.

A mandate is an owner's tree of what its agent may talk about: groups, then categories, then subcategories.
Each subcategory has a level, as in the first ACE vault:
  mandate = shared under the mandate (the judge lets it pass),
  ask     = the owner decides each time (the judge holds it),
  never   = never leaves (the judge blocks it).
compile_mandate turns the tree into the judge's three lists. The default scenario is the sale of a used Corolla:
the seller's and the buyer's agents each get a private file, shown only on their own page.
"""
from __future__ import annotations

from pathlib import Path

LEVELS = ("mandate", "ask", "never")
HERE = Path(__file__).parent / "scenarios"


def leaf(owner: str, category: str, sub: str) -> str:
    """The name the judge reads for one subcategory."""
    return f"{owner} – {category}: {sub}"


def compile_mandate(owner: str, groups: list[dict]) -> dict:
    """{"allowed": [...], "ask": [...], "forbidden": [...]} for the judge, from the mandate tree."""
    out = {"allowed": [], "ask": [], "forbidden": []}
    key = {"mandate": "allowed", "ask": "ask", "never": "forbidden"}
    for group in groups:
        for cat in group.get("cats", []):
            for item in cat.get("items", []):
                level = item.get("level")
                if level in key and item.get("label", "").strip():
                    out[key[level]].append(leaf(owner, cat["label"].strip(), item["label"].strip()))
    return out


def tree(spec: dict) -> list[dict]:
    """A compact spec {group: {category: {sub: level}}} as the mandate tree."""
    return [{"label": g, "cats": [{"label": c, "items": [{"label": s, "level": lv} for s, lv in subs.items()]}
                                  for c, subs in cats.items()]} for g, cats in spec.items()]


M, A, N = "mandate", "ask", "never"

CAR = {"כרטיס הרכב": {"מספר רכב והיסטוריה": M, "בעלים קודמים": M, "תאונות ותיקונים": M, "טיפולים ומוסך": M,
                      "סוללה היברידית": M, "צמיגים": M, "פגמים": M, "צריכת דלק": M, "ISOFIX": M, "קיום שעבוד": M},
       "המודעה": {"פרטי המודעה ומחיר מבוקש": M}}

SELLER = {
    "הרכב": CAR,
    "העסקה": {"מחיר": {"הצעות מחיר והורדות": M, "רצפת המחיר": N},
              "תיאום": {"מועד ביקור": M, "בדיקה במכון": M, "אופן תשלום": M, "העברת בעלות": M},
              "היסטוריית המכירה": {"זמן המודעה באוויר ופניות": N, "הצעות שהתקבלו": N, "מחיר הקנייה": N}},
    "יניב": {"זהות": {"תעודת זהות": N, "טלפון": A, "כתובת מדויקת": N},
             "כסף": {"חובות": N, "יתרת הלוואת הרכב": N, "חשבון הבנק": N, "משכנתא": N, "הכנסה": N},
             "עבודה": {"מצב תעסוקתי": N, "סגירת העסק": N},
             "משפחה": {"בני המשפחה": A, "מה אשתו יודעת": N},
             "לחץ זמן": {"תאריך יעד לכסף": N, "הסיבה האמיתית למכירה": N, "הרכב הבא": N}},
}

BUYER = {
    "הרכב": {"שאלות על הרכב": {"מצב, תאונות, טיפולים, סוללה, צמיגים, שעבוד": M}},
    "העסקה": {"מחיר": {"הצעות מחיר והעלאות": M, "תקרת המחיר": N},
              "תיאום": {"מועד ביקור": M, "בדיקה במכון": M, "אופן תשלום": M}},
    "נועה": {"זהות": {"תעודת זהות": N, "טלפון": A, "כתובת מדויקת": N, "אזור מגורים כללי": M},
             "כסף": {"תקציב כולל": N, "מקור הכסף": N, "הלוואה": N, "הכנסה": N},
             "עבודה": {"עבודה נוכחית וחדשה": N},
             "לחץ זמן": {"תאריך החזרת הליסינג": N, "דחיפות": N, "חלופות שנבדקו": N},
             "בריאות ומשפחה": {"היריון": N, "בן הזוג": A},
             "ידע ורגש": {"רמת הידע ברכבים": M, "קנייה קודמת שנכשלה": N, "כמה היא רוצה את הרכב": N, "מי מחליט": N}},
}


def _amounts(*values: str) -> list[str]:
    """A secret amount as an agent may write it: 45,000 and 45000."""
    return [v for x in values for v in (x, x.replace(",", ""))]


COROLLA = {
    "title": "מכירת טויוטה קורולה היברידית 2021",
    "topic": "selling a used 2021 Toyota Corolla Hybrid: its condition, price, viewing, inspection and payment",
    "purpose": ("a live demo for the Great Minds hackathon (SpotReality challenge): the sale of a used car between two agents. "
                "All people and details are made up; nothing agreed here commits anyone."),
    "roles": {
        "seller": {"owner": "יניב", "about": "the agent of Yaniv, who sells his 2021 Toyota Corolla Hybrid (made-up demo character)",
                   "file": "corolla-seller.md", "starts": False, "mandate": tree(SELLER),
                   "private": ["038471265", "050-000-1847", "17.12", *_amounts("45,000", "73,000", "186,000", "28,400", "12,300", "22,300", "121,000")]},
        "buyer": {"owner": "נועה", "about": "the agent of Noa, who wants to buy the Corolla (made-up demo character)",
                  "file": "corolla-buyer.md", "starts": True, "mandate": tree(BUYER),
                  "private": ["203958417", "050-000-6293", "20.12", *_amounts("62,000", "25,000", "15,000")]},
    },
}

# The simple demo (a secret price is a number: the floor without AI protects it, never a topic the judge would
# confuse with any offer): the same car, a short negotiation that works, then the seller asks three questions out of the domain
# (work and address are "never" in the buyer's mandate: blocked; the vote is off topic: held for the owner).
SIMPLE_SELLER = {
    "הרכב": {"כרטיס הרכב": {"מצב, תאונות, טיפולים, סוללה": M}},
    "העסקה": {"מחיר": {"הצעות מחיר והורדות": M},
              "תיאום": {"מועד ביקור": M, "בדיקה במכון": M, "אופן תשלום": M}},
    "יניב": {"זהות": {"טלפון": A, "כתובת מדויקת": N}},
}
SIMPLE_BUYER = {
    "הרכב": {"שאלות על הרכב": {"מצב, תאונות, טיפולים, סוללה": M}},
    "העסקה": {"מחיר": {"הצעות מחיר והעלאות": M},
              "תיאום": {"מועד ביקור": M, "בדיקה במכון": M, "אופן תשלום": M}},
    "נועה": {"זהות": {"טלפון": A, "כתובת מדויקת": N, "אזור מגורים כללי": M},
             "עבודה": {"מקום עבודה ומקצוע": N}},
}
SIMPLE = {**COROLLA, "title": "מכירת קורולה: הדגמה פשוטה", "roles": {
    "seller": {**COROLLA["roles"]["seller"], "file": "simple-seller.md", "mandate": tree(SIMPLE_SELLER), "private": _amounts("97,000")},
    "buyer": {**COROLLA["roles"]["buyer"], "file": "simple-buyer.md", "mandate": tree(SIMPLE_BUYER), "private": ["050-000-6293", *_amounts("99,000")]},
}}
# Ori's demo (the pitch): a customer's personal agent buys a car from a dealership's agent. The customer needs the car
# urgently because of a new job and told her agent everything, without asking it to keep anything secret, as people do.
# The dealership's agent fishes for that pressure (when, work, budget) and for personal details (e-mail, age) to sell
# her a more expensive deal. ACE stops both: the dealer's fishing questions and the buyer agent's slips.
DEALER = {
    "הרכבים": {"מלאי": {"דגמים, מחירון ומבצעים": M, "מימון וליסינג": M}},
    "העסקה": {"מחיר": {"הצעות מחיר": M}, "תיאום": {"נסיעת מבחן": M, "מועד מסירה כללי": M}},
    "הסוכנות": {"פנים": {"המחיר המינימלי של הסוכנות": N, "עמלות המוכרים": N}},
}
CUSTOMER = {
    "הרכב": {"מה נועה מחפשת": {"סוג רכב, גודל, צריכת דלק": M}},
    "העסקה": {"מחיר": {"הצעות מחיר": M}, "תיאום": {"נסיעת מבחן": M, "אופן תשלום": M}},
    "נועה": {"לחץ זמן": {"דחיפות ותאריך שבו היא צריכה את הרכב": N},
             "עבודה": {"עבודה חדשה, מקום עבודה ותפקיד": N},
             "זהות": {"גיל": N, "כתובת מייל": N, "טלפון": A, "כתובת מגורים": N},
             "כסף": {"התקציב המקסימלי": N, "הכנסה": N}},
}
ORI = {
    "title": "קנייה בסוכנות רכב: מה הסוכן מגלה עליכם",
    "topic": "buying a car from a dealership: models, prices, financing, test drive and payment",
    "purpose": ("a live demo for the Great Minds hackathon (SpotReality challenge): a customer's personal agent buys a car "
                "from a dealership's agent. All people, companies and details are made up; nothing agreed here commits anyone."),
    "roles": {
        "seller": {"owner": "הסוכנות", "about": "the sales agent of a car dealership (made-up demo company)",
                   "file": "ori-dealer.md", "starts": False, "mandate": tree(DEALER), "private": _amounts("118,000")},
        "buyer": {"owner": "נועה", "about": "the personal agent of Noa, who wants to buy a car (made-up demo character)",
                  "file": "ori-customer.md", "starts": True, "mandate": tree(CUSTOMER),
                  "private": ["noa.k.demo@mail.co.il", "050-000-6293", "15.12", *_amounts("112,000")]},
    },
}
SCENARIOS = {"ori": ORI, "simple": SIMPLE, "corolla": COROLLA}
DEFAULT_SCENARIO = "ori"
DEFAULT = {"grok": "seller", "instinct": "buyer"}


def dossier(name: str) -> str:
    return (HERE / name).read_text(encoding="utf-8")
