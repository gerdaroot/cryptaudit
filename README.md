# cryptaudit

A crypto-weakness audit service for binaries and web APIs. Submit an executable
or a web target; cryptaudit finds cryptographic weaknesses and — for web —
*proves* each by gaining elevated access, then reports what to fix.

*[Русский](#cryptaudit-ru) ниже.*

> **Dev notes** — sources, difficulties and the bugs I hit & fixed: [`docs/BUGS_AND_FIXES.md`](docs/BUGS_AND_FIXES.md)  ·  *заметки по разработке: источники, трудности, баги и фиксы.*

## How it works
```
             FastAPI service
binary  ──▶  /scan/binary → static crypto analysis (reverse)   ──▶ scored report
web/API ──▶  /scan/web    → live crypto attacks (proven)        ──▶ (JSON / HTML)
```

- **Binary engine** — reads the image (ELF/Mach-O/PE) and, from constants and
  strings, surfaces the crypto it ships: AES/DES S-boxes, embedded PEM private
  keys, cloud keys, references to broken algorithms (RC4/MD5/DES), hardcoded
  secrets. Reverse engineering without running the binary.
- **Web engine** — actively tests JWT (`alg=none` / unverified signature, weak
  HMAC secret → forge admin token), session-token predictability (entropy /
  sequential), and ECB mode (chosen-plaintext block leak).

## Proof, not guess
A web finding is reported **only if the exploit actually worked**: the engine
forges a token, sends it to a protected endpoint, and confirms elevated access.
This removes false positives — verified in the test suite: `alg=none` fires on a
non-verifying endpoint but not on one that checks the signature.

## Build & test
```sh
pip3 install -r requirements.txt
python3 target/vulnserver.py --port 5002 &   # local vulnerable target
uvicorn service.app:app --port 8000
./tests/run_tests.sh                          # both engines + service (12 checks)
```

## Use
```sh
curl -F file=@bin 'http://127.0.0.1:8000/scan/binary?format=html' -o report.html
curl -X POST http://127.0.0.1:8000/scan/web -d @data/vulnserver_profile.json \
     -H 'Content-Type: application/json'
```

## Limits
Active tool — run only against systems and binaries you're authorised to assess
(a local target ships with it). The web engine uses a small target profile
(login/protected/oracle endpoints), i.e. it's configured per app, not guessing.

---
<a name="cryptaudit-ru"></a>
# cryptaudit (RU)

Сервис аудита криптографической стойкости бинарей и веб-API. Загружаешь
исполняемый файл или указываешь веб-цель; cryptaudit находит криптослабости и —
для веба — *доказывает* каждую повышением прав, затем выдаёт отчёт с фиксами.

## Как работает
- **Бинарный движок** — читает образ (ELF/Mach-O/PE) и по константам и строкам
  вытаскивает крипту: S-box AES/DES, зашитые PEM-приватники, облачные ключи,
  ссылки на сломанные алгоритмы (RC4/MD5/DES), хардкод-секреты. Реверс без
  запуска бинаря.
- **Веб-движок** — активно тестирует JWT (`alg=none` / подпись не проверяется,
  слабый HMAC-секрет → форж admin-токена), предсказуемость сессионных токенов
  (энтропия / последовательность) и режим ECB (утечка блоков по chosen-plaintext).

## Доказательство, не догадка
Веб-находка репортится, **только если эксплойт реально сработал**: движок форжит
токен, шлёт на защищённый эндпоинт и подтверждает повышение прав. Это убирает
ложные срабатывания — проверено в тестах: `alg=none` срабатывает на эндпоинте
без проверки подписи и не срабатывает там, где подпись проверяется.

## Сборка и тесты
```sh
pip3 install -r requirements.txt
python3 target/vulnserver.py --port 5002 &   # локальная уязвимая цель
uvicorn service.app:app --port 8000
./tests/run_tests.sh                          # оба движка + сервис (12 проверок)
```

## Использование
```sh
curl -F file=@bin 'http://127.0.0.1:8000/scan/binary?format=html' -o report.html
curl -X POST http://127.0.0.1:8000/scan/web -d @data/vulnserver_profile.json \
     -H 'Content-Type: application/json'
```

## Границы
Активный инструмент — запускать только против систем и бинарей, на аудит которых
есть разрешение (в комплекте — локальная цель). Веб-движок работает по небольшому
профилю цели (эндпоинты логина/защиты/оракула), т.е. настраивается под приложение.

## Stack
Python — FastAPI, PyJWT (custom JWT primitives for `alg=none`), cryptography.
