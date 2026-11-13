"""AutoYARA — YARA qoidalarini avtomatik generatsiya qiluvchi tizim.

Asosiy oqim:
    1. Statik tahlil (hashlar, PE tuzilmasi, satrlar, IOC'lar)
    2. (ixtiyoriy) Cuckoo/CAPE sandbox'da dinamik tahlil
    3. LLM yordamida YARA qoidasini yaratish
    4. Qoidani avtomatik tekshirish (kompilyatsiya, namunaga mos kelishi,
       satrlarning haqiqiyligi, false-positive) va LLM bilan tuzatish sikli
    5. Natijani saqlash va (ixtiyoriy) Cuckoo'ga deploy qilish

Muhim: tizim namunani HECH QACHON ishga tushirmaydi — faqat baytlarini o'qiydi.
"""

__version__ = "1.0.0"
__all__ = ["__version__"]
