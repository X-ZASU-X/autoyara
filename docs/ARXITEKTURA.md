# AutoYARA arxitekturasi

Muallif: Zavqiyev Suxrob

## 1. Masala

Antivirus tahlilchisi har bir yangi zararli dastur uchun YARA qoidasini qo'lda yozadi:
namunani ochadi, o'ziga xos satrlarni qidiradi, qoidani yozadi va uning toza fayllarda
xato signal bermasligini tekshiradi. Bu jarayon har bir namunaga 30–60 daqiqa vaqt oladi.

AutoYARA shu jarayonni avtomatlashtiradi. Tahlilni dastur bajaradi, qoidani LLM yozadi,
qoidaning to'g'riligini esa validator kafolatlaydi.

## 2. Umumiy sxema

```
 namuna.exe
     │
     ▼
 ┌──────────────────────┐     ┌──────────────────────────┐
 │ 1. Statik tahlil      │     │ 2. Cuckoo / CAPE sandbox  │  (ixtiyoriy)
 │  hash, PE, satrlar,   │     │  REST API: submit → wait  │
 │  IOC, entropiya       │     │  → report.json            │
 └──────────┬───────────┘     └────────────┬─────────────┘
            ▼                              │
 ┌──────────────────────┐                  │
 │ 3. Nomzod satrlar     │                  │
 │  ball qo'yish,        │                  │
 │  goodware filtri      │                  │
 └──────────┬───────────┘                  │
            ▼                              ▼
 ┌─────────────────────────────────────────────────┐
 │ 4. LLM (Claude / GPT / Ollama)                    │◄──────────┐
 │  system prompt (qoidalar) + <sample_data> (JSON)  │           │ tuzatish
 └──────────┬──────────────────────────────────────┘           │ ko'rsatmasi
            ▼                                                   │
 ┌─────────────────────────────────────────────────┐           │
 │ 5. Validator                                     │── xato ───┘
 │  kompilyatsiya → namunaga moslik → grounding     │  (max_attempts marta)
 │  → false-positive → lint                         │
 └──────────┬──────────────────────────────────────┘
            ▼ yaroqli (yoki zaxira: offline shablon)
 ┌─────────────────────────────────────────────────┐
 │ 6. Saqlash: output/<sha256>/*.yar, analysis.json, │
 │    generation.json  →  (ixtiyoriy) Cuckoo'ga deploy│
 └─────────────────────────────────────────────────┘
```

## 3. Modullar

| Modul | Vazifasi |
|---|---|
| `analysis/filetype.py` | Fayl turi ("magic" baytlar), entropiya |
| `analysis/strings.py` | ASCII/UTF-16 satrlar, IOC tasnifi (URL, IP, mutex, registr ...) |
| `analysis/pe.py` | PE tuzilmasi: bo'limlar, importlar, imphash, PDB, resurslar, sertifikat, anomaliyalar |
| `analysis/goodware.py` | Toza dasturlar satrlari bazasi va umumiy satrlar shablonlari |
| `analysis/static.py` | Statik tahlil orkestratori |
| `generation/candidates.py` | Satrlarga ball qo'yish, shovqin va umumiy satrlarni chiqarib tashlash |
| `generation/template.py` | LLM'siz (offline) qoida generatori, LLM ishlamaganda zaxira variant |
| `generation/yarautil.py` | YARA escape, LLM javobidan qoidani ajratish, `strings:` bo'limini parse qilish |
| `llm/client.py` | Anthropic, OpenAI, Ollama HTTP klientlari |
| `llm/prompts.py` | System prompt, ma'lumotlar prompti, tuzatish prompti |
| `validation/validator.py` | 5 bosqichli avtomatik tekshiruv |
| `sandbox/cuckoo.py` | Cuckoo 2.x / CAPEv2 REST API, hisobotni o'qish, qoidani deploy qilish |
| `pipeline.py` | Barcha bosqichlarni birlashtiradi, tuzatish sikli |
| `cli.py` | Buyruqlar qatori |
| `web/` | Flask veb-interfeysi |

## 4. Asosiy g'oyalar va qarorlar

### 4.1. Nega LLM'ga barcha satrlar berilmaydi?
Faylda minglab satr bo'lishi mumkin. Ularning ko'pchiligi kompilyator, runtime va Windows API
satrlari bo'lib, har bir dasturda uchraydi. Shuning uchun satrlarga ball qo'yiladi:
URL, IP, PDB, mutex, ransom matni yuqori ball oladi, API nomlari past ball oladi.
Toza fayllarda uchraydigan satrlar, PE sarlavhasi, sertifikat va ikonka baytlari esa
butunlay chiqarib tashlanadi. LLM'ga eng yaxshi 60 ta satr beriladi.

### 4.2. Grounding: LLM gallyutsinatsiyasiga qarshi
LLM ba'zan faylda yo'q satrni "o'ylab topadi". Validator qoidadagi har bir satrni
alohida kichik YARA qoidasiga aylantiradi va namunada qidiradi. Topilmagan satr xato
hisoblanadi va LLM'ga *"bu satrlar namunada yo'q"* degan ko'rsatma qaytariladi.
Bu tekshiruv kodlash xatolarini ham ushlaydi, masalan `ascii` o'rniga `wide` kerak bo'lgan holatni.

### 4.3. False-positive tekshiruvi
Qoida toza fayllar papkasidagi (masalan, `C:\Windows\System32`) har bir faylda sinaladi.
Birorta faylda ham ishlasa, qoida rad etiladi va LLM'ga qaysi satrlar sabab bo'lgani aytiladi.
Fayllar birma-bir o'qiladi (xotirada faqat ro'yxati saqlanadi), namunaning aynan nusxasi esa
false-positive hisoblanmaydi.

Offline shablon ham shu ma'lumotdan foydalanadi: FP bergan satrlar (yoki `pe.imphash()` /
`$ep` sharti) olib tashlanib, qoida qayta yaratiladi. Hech qanday dalil qolmasa, SHA256
bo'yicha aniq qoida yoziladi. Masalan, `notepad.exe` uchun dastlabki shablon 300 ta tizim
faylidan 166 tasida ishlagan, tozalashdan keyin esa birortasida ham ishlamaydi.

Shifrlangan yoki siqilgan bloklardan tasodifan chiqqan qisqa "satrlar" (`%9uKjY`,
`/93]eB.me`) nomzodlar ro'yxatiga tushmaydi. Shovqin filtridan tashqari, satr atrofidagi
baytlarning entropiyasi ham tekshiriladi (> 7.0 bo'lsa, satr tasodifiy hisoblanadi).

### 4.4. Tuzatish sikli (self-repair)
Validator xatolari inglizcha aniq ko'rsatma ko'rinishida LLM'ga suhbatning davomi sifatida
yuboriladi. Standart holatda 3 ta urinish beriladi. Hech biri yaroqli bo'lmasa, offline
shablon qoidasi ishlatiladi. Shu tufayli tizim har doim natija beradi.

### 4.5. Kirish nuqtasi (entry point) kodi
Dastur boshlanish kodi ko'pincha kompilyator yoki packer tomonidan yoziladi va minglab
dasturlarda bir xil bo'ladi. Shuning uchun `$ep at pe.entry_point` sharti faqat boshqa
dalil bo'lmaganda ishlatiladi. Xuddi shu sababdan `pe.imphash()` 10 tadan kam importli
fayllarda ishlatilmaydi.

### 4.6. Xavfsizlik
* Namuna hech qachon lokal ishga tushirilmaydi, faqat baytlari o'qiladi.
* Dinamik tahlil faqat foydalanuvchi ko'rsatgan sandbox'da bajariladi.
* **Prompt injection:** namunadagi satrlar hujumchi nazoratida bo'ladi. Ular LLM'ga
  `<sample_data>` bloki ichida JSON ko'rinishida beriladi va system prompt ularni faqat
  ma'lumot sifatida ko'rishni buyuradi. LLM aldansa ham, validator noto'g'ri qoidani o'tkazmaydi.
* LLM yozgan qoidalar `include` direktivasisiz kompilyatsiya qilinadi. Aks holda aldangan model
  `include "C:/..."` orqali kompyuterdagi faylni o'qib, uning mazmunini xato xabari orqali
  keyingi promptga chiqarishi mumkin edi.
* Veb-interfeys standart holatda faqat `127.0.0.1` da ishlaydi. Yuklangan fayl vaqtinchalik
  papkada saqlanadi va tahlildan keyin o'chiriladi. Yuklab olish manzillari path traversal'dan himoyalangan.
  Boshqa saytdan yuborilgan POST so'rovlar (CSRF) `Origin` sarlavhasi bo'yicha rad etiladi.
* Konfiguratsiyadagi noma'lum kalit yoki noto'g'ri turdagi qiymat aniq xato beradi, jimgina
  e'tiborsiz qoldirilmaydi.
* API kalitlari konfiguratsiya fayliga emas, muhit o'zgaruvchilariga yoziladi.

## 5. Cuckoo integratsiyasi

| Amal | Cuckoo 2.x | CAPEv2 |
|---|---|---|
| Yuborish | `POST /tasks/create/file` | `POST /apiv2/tasks/create/file/` |
| Holat | `GET /tasks/view/<id>` | `GET /apiv2/tasks/status/<id>/` |
| Hisobot | `GET /tasks/report/<id>` | `GET /apiv2/tasks/get/report/<id>/` |
| Token | `Authorization: Bearer <t>` | `Authorization: Token <t>` |
| Deploy papkasi | `~/.cuckoo/yara/binaries/` | `/opt/CAPEv2/data/yara/binaries/` |

Hisobotdan quyidagilar olinadi: signaturalar, mutexlar, yozilgan fayllar, registr kalitlari,
bajarilgan buyruqlar, DNS va IP manzillar, HTTP so'rovlar, User-Agent'lar va tashlangan fayllar.
Sandbox'ning o'z xizmat trafigi (8.8.8.8, msftconnecttest.com va h.k.) chiqarib tashlanadi.
Bu ma'lumotlar LLM'ga satrlarni tanlash va oilani (family) aniqlash uchun kontekst sifatida beriladi.

## 6. Testlar

`pytest` bilan 69 ta test ishlaydi. Ular xavfsiz soxta namuna (`tests/fixtures/make_sample.py`)
va soxta LLM / soxta Cuckoo API (mock) yordamida barcha modullarni tekshiradi. Testlar uchun
internet, API kalit yoki Cuckoo serveri kerak emas.
