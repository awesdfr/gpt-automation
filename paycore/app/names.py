"""随机持卡人姓名。

账单姓名与卡台"订单客人姓名"都不再留空：调用方没给名字时按任务国家生成一个
符合当地常见写法的姓名。Stripe 账单侧习惯全大写，卡台订单侧用常规大小写。
"""
from __future__ import annotations

import random

FIRST = {
    "ph": ["Juan", "Jose", "Mark", "Angelo", "Ramon", "Carlo", "Miguel", "Paolo",
           "Rafael", "Emmanuel", "Maria", "Ana", "Liza", "Grace", "Joy",
           "Kristine", "Michelle", "Angelica", "Dennis", "Rodel"],
    "eg": ["Ahmed", "Mohamed", "Mahmoud", "Mostafa", "Youssef", "Karim", "Omar",
           "Amr", "Hany", "Tarek", "Fatma", "Aya", "Mona", "Sara", "Nour", "Dina"],
    "cl": ["Sebastian", "Matias", "Cristobal", "Ignacio", "Felipe", "Diego",
           "Camila", "Javiera", "Constanza", "Francisca", "Valentina", "Antonia"],
    "us": ["James", "Michael", "Robert", "Daniel", "William", "Christopher",
           "Ashley", "Emily", "Sarah", "Jessica", "Brian", "Kevin"],
}

LAST = {
    "ph": ["Dela Cruz", "Santos", "Reyes", "Ramos", "Bautista", "Villanueva",
           "Mendoza", "Garcia", "Aquino", "Domingo", "Castro", "Salazar", "Mercado"],
    "eg": ["Hassan", "Ali", "Ibrahim", "Elsayed", "Mahmoud", "Fahmy", "Nasser",
           "Zaki", "Abdelrahman", "Shawky"],
    "cl": ["Rojas", "Silva", "Fuentes", "Contreras", "Sepulveda", "Morales",
           "Castillo", "Vergara", "Navarrete"],
    "us": ["Smith", "Johnson", "Brown", "Davis", "Wilson", "Miller", "Anderson",
           "Taylor", "Thomas", "Moore"],
}

# 常见别名 → 使用的姓名库
ALIASES = {
    "ef": "ph", "en": "us", "gb": "us", "au": "us", "ca": "us", "us": "us",
    "philippines": "ph", "egypt": "eg", "chile": "cl",
}


def _pool(country: str) -> str:
    code = (country or "").strip().lower()
    code = ALIASES.get(code, code)
    return code if code in FIRST else "us"


def random_pair(country: str = "us") -> tuple[str, str]:
    key = _pool(country)
    return random.choice(FIRST[key]), random.choice(LAST[key])


def random_name(country: str = "us", *, upper: bool = True) -> str:
    """返回 `First Last`；`upper=True` 给 Stripe 账单用（全大写）。"""
    first, last = random_pair(country)
    name = f"{first} {last}"
    return name.upper() if upper else name


def random_holder(country: str = "us") -> str:
    """卡库/卡台订单客人姓名的常规写法。"""
    return random_name(country, upper=False)
