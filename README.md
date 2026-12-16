# Hyena

Фоновый инструмент для построения **карты API веб-приложения**, контекстного рекурсивного фаззинга и **проверки разграничения прав доступа** (`admin` vs `user` vs `unauth`) с анализом через локальный **[gigacode-serve](https://github.com/errypie/gigacode)**.

Что умеет MVP (Этап 1):
- **Импорт `.har` из Chrome/Firefox DevTools:** прокликали админку → «Save all as HAR» → загрузили в Hyena. Она сама вытащит все реальные API (включая `POST/PUT` тела и ID объектов), **сама подтянет куки и `Authorization`**, и переиграет всё от `user`/`unauth`.
- **Интерактивный Playwright SPA-краулер (`crawler-node/spa_crawler.mjs`):** кликает по меню, сайдбарам и вкладкам (пропуская деструктивные кнопки), перехватывает XHR/Fetch-запросы и runtime JS-чанки.
- **Глубокий парсер JS-бандлов и Webpack/Vite lazy-чанков:** разбирает `asset-manifest.json` / `manifest.json`, `<link rel="modulepreload">` и динамические импорты `.js`, вытаскивая скрытые маршруты даже со страниц, куда не кликали.
- **Рекурсивный фаззер директорий/API (2 уровня):** soft-404 / SPA-fallback калибровка, встроенный словарь + **контекстный словарь от gigacode (Qwen)** + автоподключение `ffuf` (если установлен в PATH).
- **2-ступенчатый LLM-анализ (`gigacode-serve`):** Semantic Diff + Adversarial Validator отсеивают soft-403, редиректы и публичные справочники.
- **Офлайн Web UI:** простая форма запуска (без ручного YAML!) + таблица **Карта API × Роли**, боковой diff ответов, `curl` и кнопки триажа (решения запоминаются в SQLite).

---

## Установка

Требуется Python 3.9+ (собранный UI уже в `frontend/dist`, поэтому `npm install` на рабочей машине не обязателен).

```bash
git clone git@github.com:errypie/hyena.git
cd hyena

python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

*(Опционально — для интерактивного Playwright SPA-краулера; скачивать Chromium **не нужно**, Hyena сама подхватит уже установленный на машине Chrome / Edge / Chromium / Яндекс.Браузер)*:
```bash
cd crawler-node && PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD=1 npm install && cd ..
```
Если браузер лежит в нестандартной папке, задайте путь через переменную `HYENA_BROWSER_PATH=/путь/к/chrome` или `crawl.browser_executable_path` в YAML.

---

## Подключение к `gigacode-serve`

Hyena уже настроена на локальный [gigacode-serve](https://github.com/errypie/gigacode) (`http://127.0.0.1:8765`):
- По умолчанию использует **`http://127.0.0.1:8765/proxy/v1`** и `fast_model: "auto"` / `reasoning_model: "auto"` (сама выбирает Qwen для словарей и DeepSeek для диффа/валидации).
- Если `/proxy/v1` недоступен, автоматически переключится на **`http://127.0.0.1:8765/v1`** (`model="gigacode"`).
- Если `gigacode-serve` запущен с `--token`, укажите его в поле API key / `llm.api_key`.

---

## Как пользоваться

### 1. Запуск Web UI (рекомендуемый способ — простая форма + HAR)

```bash
source .venv/bin/activate
uvicorn backend.api:app --host 127.0.0.1 --port 8000
```

Откройте **http://127.0.0.1:8000** → **«+ Новый фоновый скан»**:
- **Самый быстрый способ для SPA:** в Chrome DevTools (вкладка Network) прокликайте основные разделы под `admin`, нажмите ПКМ → **«Save all as HAR with content»** и загрузите файл кнопкой **«Загрузить admin.har»** — URL, все API-ручки и куки заполнятся автоматически! То же самое для `user` (или просто вставьте куку через Ctrl+V).
- При необходимости отметьте **Playwright SPA-краулер**, **Глубокий парсинг JS-чанков**, **Рекурсивный фаззинг** и нажмите **«Запустить в фоне»**.

### 2. Запуск из консоли (CLI / cron)

```bash
cp config.example.yaml config.staging.yaml
python3 run_scan.py --config config.staging.yaml
```
В YAML также можно указать `har_path: "./admin.har"` в блоке роли — Hyena загрузит эндпоинты и куки автоматически.

### 3. Проверка на локальном демо-стенде

```bash
# Терминал 1
python3 demo_target.py

# Терминал 2
uvicorn backend.api:app --host 127.0.0.1 --port 8000
```

## Диагностика локальных сервисов

В активированном окружении выполните `python3 check_services.py`. Проверка читает
`/health` и `/capabilities` [Qwen Serve](https://github.com/QwenLM/qwen-code/blob/main/docs/users/qwen-serve.md)
на порту 4170 и списки моделей GigaCode на порту 8765. Она не открывает
агентские сессии, не передаёт страницы и не меняет провайдера Hyena.
Доступность сервиса ещё не подтверждает, что модель может ответить.

## Если вместо данных открывается страница ошибки

HTTP 200 означает, что сервер успешно вернул содержимое. Внутри может быть
страница «Не найдено» или форма входа. Сохраните исходный HTTP-код и отдельно
отметьте, что именно показывает страница. Упоминание «404» в обычном тексте
само по себе не доказывает ошибку.

Если вместо данных видна форма входа, проверьте в браузере, открывается ли
нужная страница в вашей учётной записи. Возможно, сессия истекла. Войдите
заново через обычную форму сайта. Если проблема осталась, причина неясна.
Не отправляйте cookies, токены и полные HAR-файлы в чат или отчёт об ошибке.
