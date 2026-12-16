# Hyena

Фоновый инструмент для построения **карты API веб-приложения**, контекстного фаззинга директорий и **проверки разграничения прав доступа** (`admin` vs `user` vs `unauth`) с анализом через локальный **[gigacode-serve](https://github.com/errypie/gigacode)**.

Что делает MVP (Этап 1):
- Собирает эндпоинты сайта напрямую (HTML/формы, парсинг JS-бандлов, OpenAPI/Swagger, `robots.txt`, опционально Playwright SPA).
- Фаззит скрытые пути с калибровкой soft-404 и контекстным словарём от LLM.
- Поддерживает корпоративные **CA / mTLS-сертификаты**, куки и заголовки для каждой роли.
- Сравнивает ответы `admin` / `user` / `unauth`, отсеивает soft-403 и шум через 2-ступенчатый LLM-анализ (**Semantic Diff + Adversarial Validator**).
- Отдаёт офлайн Web UI с таблицей **Карта API × Роли**, diff-просмотром, `curl` и кнопками подтверждения (решения запоминаются в SQLite).

---

## Установка

Требуется Python 3.9+ (Node.js нужен только для пересборки UI или Playwright SPA-краулера; собранный UI уже лежит в `frontend/dist`).

```bash
git clone git@github.com:errypie/hyena.git
cd hyena

python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

*(Опционально — только если тестируете тяжёлый React/Vue SPA и включите `crawl.use_playwright_spa: true`)*:
```bash
cd crawler-node && npm install && npx playwright install chromium && cd ..
```

---

## Подключение к `gigacode-serve`

Hyena уже настроена на локальный [gigacode-serve](https://github.com/errypie/gigacode) (`http://127.0.0.1:8765`):

- По умолчанию использует **`http://127.0.0.1:8765/proxy/v1`** (прямой прокси к чистым моделям со свежим токеном) и `fast_model: "auto"` / `reasoning_model: "auto"` — сама выбирает `Qwen` для словарей и `DeepSeek` (или старшую доступную модель) для диффа и валидации.
- Если `/proxy/v1` не включён (нет `device_code`), автоматически переключится на **`http://127.0.0.1:8765/v1`** (`model="gigacode"`).
- Если `gigacode-serve` запущен с `--token`, укажите его в `llm.api_key`.
- Если `gigacode-serve` выключен, скан не упадёт — отработает в эвристическом режиме.

---

## Как пользоваться

### 1. Запуск Web UI (основной способ)

```bash
source .venv/bin/activate
uvicorn backend.api:app --host 127.0.0.1 --port 8000
```

Откройте **http://127.0.0.1:8000**:
1. В сайдбаре проверьте статус **`gigacode (:8765) online`** и выбранные модели.
2. Нажмите **«+ Новый фоновый скан»** → **«Шаблон для стенда (TLS + gigacode)»**.
3. Впишите `target.base_url`, `allowed_hosts`, пути к сертификатам (`tls`) и куки/заголовки для `admin` и `user`.
4. Нажмите **«Запустить в фоне»** — смотрите карту API, фильтруйте **Аномалии**, кликайте по строкам для сравнения ответов и отмечайте вердикт (**Подтвердить баг / Ожидаемый доступ / False Positive**).

### 2. Запуск из консоли (CLI / фон / cron)

Скопируйте и заполните конфиг:
```bash
cp config.example.yaml config.staging.yaml
# отредактируйте base_url, сертификаты и куки ролей
python3 run_scan.py --config config.staging.yaml
```
Результаты автоматически сохраняются в `data/hyena.db` и видны в Web UI.

### 3. Быстрая проверка на локальном демо-стенде

```bash
# Терминал 1 — тестовый стенд с намеренными RBAC-багами и soft-403 ловушкой
python3 demo_target.py

# Терминал 2 — запуск Hyena UI (по умолчанию подставит config.demo.yaml)
uvicorn backend.api:app --host 127.0.0.1 --port 8000
```
