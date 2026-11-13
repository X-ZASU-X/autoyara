# AutoYARA

Muallif: Zavqiyev Suxrob

**YARA qoidalarini avtomatik generatsiya qiluvchi tizim.** Zararli dastur namunasini statik
tahlil qiladi, LLM yordamida YARA qoidasini yaratadi, qoidani avtomatik tekshiradi va
Cuckoo Sandbox (yoki CAPEv2) bilan integratsiya qiladi.

> Tizim namunani **hech qachon ishga tushirmaydi**, faqat baytlarini o'qiydi.
> Dinamik tahlil faqat siz ko'rsatgan sandbox serverida bajariladi.

## Imkoniyatlar

| Bosqich | Nima qiladi |
|---|---|
| Statik tahlil | Xeshlar, fayl turi, entropiya, PE tuzilmasi (bo'limlar, importlar, imphash, PDB, resurslar, sertifikat, packer, anomaliyalar), ASCII/UTF-16 satrlar va IOC'lar |
| Nomzod satrlar | Satrlarga ball qo'yish; toza dasturlarda uchraydigan, sertifikat, manifest va ikonka satrlarini chiqarib tashlash |
| LLM generatsiya | Anthropic Claude, OpenAI yoki Ollama (lokal, bepul). Offline shablon rejimi ham bor |
| Validatsiya | Kompilyatsiya, namunaga moslik, **grounding** (har bir satr namunada bormi), **false-positive** (toza fayllar papkasida), sifat tekshiruvi |
| Tuzatish sikli | Xatolar LLM'ga qaytariladi va u qoidani tuzatadi (standart: 3 urinish), keyin zaxira sifatida shablon ishlatiladi |
| Cuckoo / CAPE | Namunani yuborish, kutish, hisobotni LLM promptiga qo'shish, tayyor qoidani sandbox'ga joylash (deploy) |
| Interfeys | CLI (`autoyara ...`) va veb-interfeys (Flask) |

Batafsil arxitektura: [docs/ARXITEKTURA.md](docs/ARXITEKTURA.md)

## O'rnatish

Python 3.10 yoki undan yangi versiya kerak.

```bash
pip install -r requirements.txt
pip install -e .          # `autoyara` buyrug'i paydo bo'ladi (ixtiyoriy)
```

`pip install -e .` qilinmasa, `autoyara` o'rniga `python -m autoyara` deb yozing.

## Tezkor boshlash (LLM'siz)

```bash
python tests/fixtures/make_sample.py                     # xavfsiz soxta namuna yaratadi
python -m autoyara analyze tests/fixtures/fake_malware.exe
python -m autoyara generate tests/fixtures/fake_malware.exe --goodware-dir C:/Windows/System32
```

Natijalar `output/<sha256>/` papkasiga saqlanadi:
- `AutoYARA_<nom>_<hash>.yar`: YARA qoidasi;
- `analysis.json`: statik tahlil natijasi;
- `generation.json`: nomzod satrlar va barcha urinishlar (har birining validatsiya natijasi bilan);
- `sandbox.json`: dinamik tahlil natijasi (agar bo'lsa).

## LLM ulash

API kalitini **muhit o'zgaruvchisiga** yozing (konfiguratsiya fayliga yozmang):

```powershell
# PowerShell
$env:ANTHROPIC_API_KEY = "sk-ant-..."
python -m autoyara generate namuna.exe --provider anthropic --goodware-dir C:\Windows\System32
```

| Provayder | Sozlash | Standart model |
|---|---|---|
| `anthropic` | `ANTHROPIC_API_KEY` | `claude-sonnet-5-5` |
| `openai` | `OPENAI_API_KEY` | `gpt-4.1-mini` |
| `ollama` | [ollama.com](https://ollama.com) o'rnatib, `ollama pull qwen2.5-coder:7b` | `qwen2.5-coder:7b` |
| `offline` | kerak emas | shablon |

Model boshqa bo'lishi kerak bo'lsa: `--model <nom>`. Lokal (Ollama) model protsessorda sekin ishlaydi,
shuning uchun uning vaqt chegarasi 900 soniya va kontekst oynasi 16384 token (`[llm] timeout`, `num_ctx`). LLM'ga nima yuborilishini ko'rish:
`python -m autoyara prompt namuna.exe`.

## Cuckoo Sandbox

```bash
python -m autoyara init                     # autoyara.toml yaratadi, [cuckoo] bo'limini to'ldiring
$env:CUCKOO_API_TOKEN = "..."               # agar API token bilan himoyalangan bo'lsa

python -m autoyara generate namuna.exe --sandbox --provider anthropic   # yuborish + kutish + qoida
python -m autoyara generate namuna.exe --sandbox --deploy               # + qoidani Cuckoo'ga joylash
python -m autoyara generate namuna.exe --sandbox-report report.json     # tayyor hisobotdan foydalanish

python -m autoyara cuckoo submit namuna.exe --wait
python -m autoyara cuckoo report 42 -o report.json
python -m autoyara cuckoo parse report.json
python -m autoyara cuckoo deploy output/.../qoida.yar
```

`autoyara.toml` da `[cuckoo] enabled = true` bo'lsa, `generate` har safar sandbox'dan
foydalanadi (`--sandbox` yozish shart emas). Veb-interfeysda esa sandbox belgisi oldindan qo'yilgan bo'ladi.

Cuckoo 2.x uchun `flavor = "cuckoo"` (`cuckoo api` buyrug'i 8090-portni ochadi),
CAPEv2 uchun `flavor = "cape"` va `url = "http://<server>:8000"`.
Cuckoo serveri bo'lmasa, integratsiyani `tests/fixtures/cuckoo_report.json` bilan ko'rsatish mumkin.

## Barcha buyruqlar

| Buyruq | Vazifasi |
|---|---|
| `analyze <fayl> [--json]` | Statik tahlil |
| `generate <fayl> [...]` | To'liq jarayon: tahlil, LLM, validatsiya, saqlash |
| `validate <qoida.yar> <fayl> [--goodware-dir D]` | Tayyor qoidani tekshirish |
| `prompt <fayl>` | LLM promptini ko'rsatish |
| `goodware build <papka> -o goodware.json.gz` | Toza satrlar bazasini yaratish |
| `cuckoo submit / status / report / parse / deploy` | Sandbox bilan ishlash |
| `web [--host --port]` | Veb-interfeys: http://127.0.0.1:5000 |
| `init` | Namuna `autoyara.toml` yaratish |

## Toza fayllar (false-positive himoyasi)

Ikki usul bor, ularni birga ishlatish ham mumkin:

1. **`--goodware-dir`**: har bir yaratilgan qoida shu papkadagi fayllarda sinaladi
   (masalan, `C:\Windows\System32`; standart holatda 2000 tagacha fayl tekshiriladi).
2. **`goodware build`**: toza fayllar satrlaridan baza yaratiladi. Bazada bor satrlar
   nomzodlar ro'yxatiga umuman tushmaydi.

```bash
python -m autoyara goodware build C:/Windows/System32 -o goodware.json.gz
python -m autoyara generate namuna.exe --goodware-db goodware.json.gz --goodware-dir C:/Windows/System32
```

## Testlar

```bash
python -m pytest
```

Testlar soxta namuna va soxta LLM/Cuckoo (mock) bilan ishlaydi, internet kerak emas.

## Loyiha tuzilmasi

```
autoyara/
  analysis/      statik tahlil (filetype, strings, pe, goodware, static)
  generation/    nomzod satrlar, offline shablon, YARA yordamchilari
  llm/           LLM klientlari va promptlar
  validation/    qoidani avtomatik tekshirish
  sandbox/       Cuckoo / CAPEv2 integratsiyasi
  web/           Flask veb-interfeysi
  pipeline.py    barcha bosqichlarni birlashtiruvchi oqim
  cli.py         buyruqlar qatori
tests/           pytest testlari va fixtures (soxta namuna, Cuckoo hisoboti)
docs/            arxitektura hujjati
examples/        namuna konfiguratsiya
```
