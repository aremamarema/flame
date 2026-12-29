# Flame VPN

**Flame** — панель управления VPN-подписками в духе Remnawave / 3x-ui: единая панель
(веб-интерфейс + API + сервер подписок) и агент ноды, который сам поднимает и
поддерживает прокси-ядра, сертификаты, ограничения скорости и учёт трафика.

- Один установщик `install.sh` с интерактивным мастером: домены панели, ноды и
  подписок, выбор режима **панель + нода / только панель / только нода**.
- Протоколы: **VLESS** (Reality / TLS / без шифрования), **Trojan**, **Hysteria2**,
  **WireGuard**, **SOCKS5**, **SSTP**.
- Лимиты скорости **для отдельного пользователя** и **для группы пользователей**.
- Учёт трафика по каждому пользователю, лимиты трафика, срок действия, подписки
  для v2rayN / sing-box / ссылками, роли администратора и реселлера.
- Автоматические сертификаты Let's Encrypt (ACME HTTP-01) для панели, подписок и
  TLS-инбаундов нод.
- Единый статический бинарник панели (веб-интерфейс встроен, внешних зависимостей
  и CDN нет) и отдельный бинарник агента ноды.

## Как это устроено

```
                ┌──────────────────────────── сервер панели ───────────────────────────┐
 браузер ──────▶│ flame: веб-UI, /api/v1 (сессии), /sub/<token> (подписки),            │
 (HTTPS)        │        /api/v1/agent/* (ноды), /install.sh, /download/*            │
                │        SQLite (flame.db), ACME-сертификаты, HTTP-01 на :80          │
                └───────────────────────────────▲──────────────────────────────────────┘
                                                │ HTTPS + токен ноды (опрос конфигурации, отчёт)
                ┌───────────────────────────────┴──── сервер ноды ─────────────────────┐
 клиенты ──────▶│ flame-node: sing-box (VLESS/Trojan/Hysteria2/SOCKS),                 │
 (VLESS, Trojan,│             WireGuard (wg + iptables), SSTP (sstpd),                 │
  Hysteria2,    │             локальные SOCKS5-шейперы для лимитов скорости,           │
  SOCKS5, WG,   │             сертификат: с панели или собственный ACME               │
  SSTP)         └──────────────────────────────────────────────────────────────────────┘
```

- **Панель** хранит желаемое состояние (ноды, инбаунды, клиенты, группы) и отдаёт
  агенту ноды документ с `revision` (хэш состояния). Агент опрашивает панель,
  применяет изменения только при смене `revision` и присылает отчёт: статус ядер,
  потреблённый трафик. Токены нод хранятся в базе только в виде SHA-256-хэша.
- **Нода** запускает sing-box с конфигурацией, отрендеренной панелью, и управляет
  WireGuard / SSTP / шейперами. Если sing-box недоступен, агент продолжает работать
  и показывает ошибку в статусе ядра.
- **Подписки** отдаются по адресу `/sub/<token>` (автоопределение формата по
  User-Agent), `/sub/<token>/sing-box`, `/sub/<token>/v2ray` (base64-список ссылок),
  `/sub/<token>/links` (обычный список ссылок), `/sub/<token>/info` (JSON).

### Протоколы

| Протокол  | Движок на ноде        | Транспорт / TLS                               | Лимит скорости | Учёт трафика |
|-----------|-----------------------|-----------------------------------------------|:--------------:|:------------:|
| VLESS     | sing-box              | TCP, Reality / TLS / none, `xtls-rprx-vision` | да             | да           |
| Trojan    | sing-box              | TCP + TLS                                     | да             | да           |
| Hysteria2 | sing-box              | UDP + TLS, опционально obfs `salamander`      | да             | да           |
| SOCKS5    | sing-box              | TCP, без шифрования (логин/пароль)            | да             | да           |
| WireGuard | `wg` + `ip` + iptables| UDP, ядро Linux                               | нет            | да (по пирам)|
| SSTP      | `sstpd` (sstp-server)| TCP + TLS + PPP (MS-CHAP-v2)                  | нет            | нет          |

Порты по умолчанию: VLESS `443/tcp`, Trojan `8443/tcp`, Hysteria2 `8443/udp`,
SOCKS5 `1080/tcp`, WireGuard `51820/udp`, SSTP `8444/tcp`.

### Лимиты скорости

- У **группы** задаются `speed_down_mbps` / `speed_up_mbps` (0 — без ограничения).
- У **клиента** можно задать свои значения — они переопределяют групповые
  (0 — «как в группе»). Если у клиента задано только одно направление, второе
  берётся из группы.
- У **реселлера** есть потолок `max_speed_mbps`: итоговая скорость его клиентов
  не может быть выше потолка (ограничение применяется и к клиентам без лимитов).
- Как это работает: агент ноды поднимает локальные SOCKS5-шейперы на
  `127.0.0.1` — по одному на каждый профиль `down-up` (общий token bucket на
  профиль). sing-box маршрутизирует клиентов с лимитом в соответствующий
  outbound-шейпер (`route.rules[].auth_user`), поэтому лимит действует для всех
  клиентов профиля и не требует внешних утилит (tc/iptables).
- Лимиты применяются к VLESS, Trojan, Hysteria2 и SOCKS5. **WireGuard и SSTP не
  шейпятся** (WireGuard работает через ядро ОС, SSTP — через внешний `sstpd`).
- Изменение лимита у группы или клиента меняет `revision` — агент пересоздаёт
  шейпер и перезапускает sing-box в течение одного цикла опроса (по умолчанию 8 с).

## Установка

### Требования

- Linux x86_64 или arm64, systemd, root-доступ, `curl`, `openssl`.
- Три DNS-записи A/AAAA, указывающие на сервер(ы):
  - домен панели (например, `panel.example.com`);
  - домен подписок (например, `sub.example.com`; допускается тот же, что и домен панели);
  - домен ноды (например, `node.example.com`) — для режима «панель + нода» или
    для каждой отдельной ноды.
- Свободные порты:
  - **панель**: `80/tcp` (ACME HTTP-01 и редирект), `443/tcp` в режиме «только
    панель» или `2053/tcp` в режиме «панель + нода» (443 на том же сервере занят
    VLESS Reality);
  - **нода**: `443/tcp` (VLESS), `8443/tcp` и `8443/udp` (Trojan, Hysteria2),
    `1080/tcp` (SOCKS5), `51820/udp` (WireGuard); для SSTP — порт инбаунда
    (по умолчанию `8444/tcp`); для собственного ACME ноды (режим «только нода») —
    `80/tcp`.
- Для TLS-инбаундов (Trojan, Hysteria2, VLESS TLS/Reality, SSTP) нужен
  действующий сертификат. Панель выпускает его для домена ноды через ACME и
  передаёт агенту; пока сертификата нет, TLS-инбаунды пропускаются, а остальные
  работают.

### Вариант А. Одна команда с GitHub (curl)

Проект публикуется в GitHub (`aremamarema/flame`), бинарники и установщик
раздаются через GitHub Releases — на сервер ничего не нужно копировать вручную:

```bash
curl -fsSL https://github.com/aremamarema/flame/releases/latest/download/install.sh | sudo bash
```

Как это работает:

1. Репозиторий **публичный** (`https://github.com/aremamarema/flame`).
2. В начале `internal/web/dist/install.sh` задана переменная
   `DEFAULT_BIN_BASE="https://github.com/aremamarema/flame/releases/latest/download"` —
   адрес, откуда установщик, запущенный через `curl`, скачивает
   `flame-linux-<arch>` и `flame-node-linux-<arch>`, если рядом с ним нет файлов.
   Для форка замените `aremamarema/flame` на свой репозиторий; вместо правки
   можно передать `--bin-base URL` или переменную `FLAME_BIN_BASE`.
3. Релиз создаётся тегом:

   ```bash
   git tag v0.1.0 && git push origin v0.1.0
   ```

   Workflow `.github/workflows/release.yml` сам прогонит тесты, соберёт
   статические бинарники для `amd64`/`arm64` (`make release`) и приложит к
   релизу ассеты `install.sh`, `flame-linux-amd64`, `flame-linux-arm64`,
   `flame-node-linux-amd64`, `flame-node-linux-arm64`. Ручной запуск workflow
   создаёт pre-release (`v0.1.0-dev.<N>`), не перекрывая `/releases/latest/`.
   Страница релизов: `https://github.com/aremamarema/flame/releases`.

После этого работают оба сценария:

```bash
# Панель (мастер спросит режим, домены и пароль) — с GitHub
curl -fsSL https://github.com/aremamarema/flame/releases/latest/download/install.sh | sudo bash

# Нода для существующей панели — установщик и flame-node отдаёт сама панель
curl -fsSL https://panel.example.com:2053/install.sh | sudo bash -s -- \
  --node-only --panel-url "https://panel.example.com:2053" --token "<токен>" \
  --node-domain "node2.example.com" --acme-email "admin@example.com"
```

Примечания:

- Для **приватного** репозитория анонимный `curl` не сработает: нужен токен
  (`curl -H "Authorization: Bearer <token>" -fsSL ...`), а установщику — доступ к
  ассетам релиза (проще сделать репозиторий публичным или раздавать бинарники
  через саму панель/свой сервер и `--bin-base`).
- Скачивание идёт с `github.com` и `objects.githubusercontent.com`; если сервер
  за пределами РФ/с ограниченным доступом к GitHub, используйте зеркало или
  `--bin-base` со своим URL (файлы с теми же именами).
- Установщик сам по себе не требует Git и ничего не собирает на сервере — только
  скачивает готовые бинарники.

### Вариант Б. Из каталога с бинарниками (без GitHub)

Шаг 1. Сборка бинарников (на машине разработчика):

```bash
make release     # bin/flame-linux-amd64, bin/flame-node-linux-amd64 и ...-arm64
```

`install.sh` ищет бинарники `flame-linux-<arch>` и `flame-node-linux-<arch>` рядом
с собой, в `bin/` (в том числе `../../bin`, `../../../bin`) или в каталоге
`--bin-src`. Бинарник `flame` содержит установщик и веб-интерфейс внутри себя.

Шаг 2. Скопируйте на сервер `install.sh` и каталог `bin/` (например, в
`/root/flame/`) и запустите:

```bash
sudo bash install.sh
```

Мастер спросит:

1. **Что установить**: `1) Панель + нода`, `2) Только панель`, `3) Только нода`.
2. **Домен панели** (например, `panel.example.com`).
3. **Домен подписок** (по умолчанию `sub.<домен>`).
4. **Домен ноды** — в режиме «панель + нода» (по умолчанию `node.<домен>`).
5. **Email для Let's Encrypt**.
6. **Логин администратора** (по умолчанию `admin`) и **пароль** (Enter —
   сгенерировать случайный).

Всё можно передать флагами и отключить вопросы (`--non-interactive`), полный
список — `bash install.sh --help`. Примеры:

```bash
# Панель + нода без вопросов
sudo bash install.sh --panel-plus-node --non-interactive \
  --admin-domain panel.example.com --sub-domain sub.example.com \
  --node-domain node.example.com --acme-email admin@example.com \
  --admin-password 'strong-password'

# Только панель (HTTPS на 443)
sudo bash install.sh --panel-only --admin-domain panel.example.com \
  --sub-domain sub.example.com --acme-email admin@example.com

# Только нода (установщик и бинарник скачиваются с панели)
curl -fsSL https://panel.example.com:2053/install.sh | sudo bash -s -- \
  --node-only --panel-url "https://panel.example.com:2053" --token "<токен>" \
  --node-domain "node2.example.com" --acme-email "admin@example.com"
```

Что делает установщик:

- **панель + нода**: ставит `flame` и `flame-node` в `/usr/local/bin`, создаёт
  службы `flame.service` и `flame-node.service`, настройки — в
  `/etc/flame/panel.env` и `/etc/flame/node.env` (права 0600). При первом запуске
  панель создаёт администратора, домены, базовые URL и локальную ноду с
  набором стандартных инбаундов (VLESS Reality 443, Trojan 8443, Hysteria2 8443,
  SOCKS5 1080, WireGuard 51820). HTTPS панели — на `2053`, чтобы порт 443 остался
  VLESS. Локальная нода получает сертификат у панели.
- **только панель**: ставит `flame`, публикует бинарники в `/opt/flame/bin`
  (доступны по `/download/flame-node-linux-<arch>` для установки нод одной
  командой), HTTPS на `443`. Ноды добавляются в панели: **Ноды → Добавить ноду** →
  выполнить выданную команду на сервере ноды.
- **только нода**: ставит зависимости (sing-box, WireGuard, sstpd), скачивает
  `flame-node` с панели (`/download/...`), создаёт `flame-node.service` и
  `/etc/flame/node.env`. Нода сама выпускает сертификат для своего домена через
  ACME на порту 80 (флаг `--no-node-acme` отключает это — тогда сертификат
  запрашивается у панели, если DNS домена ноды указывает на панель).

После установки панели откройте `https://<домен панели>[:порт]` — сертификат
Let's Encrypt выпустится автоматически при первом HTTPS-подключении (нужны
свободный порт 80 и корректные DNS-записи). Для отладки ACME есть
`--acme-staging` (тестовый центр, сертификаты не доверенные).

> Повторный запуск установщика перезаписывает `/etc/flame/*.env` и перезапускает
> службы; база `/var/lib/flame/flame.db` сохраняется, поэтому администратор,
> домены и настройки из панели не теряются. Пароль из `FLAME_ADMIN_PASSWORD`
> используется только при самой первой инициализации — после смены пароля в
> панели строку можно удалить из `panel.env`.

### Шаг 3. Первый вход

1. Войдите с логином/паролем администратора.
2. **Группы** — создайте группы с лимитами скорости (например, `Standard 20/10`,
   `Premium 100/50`).
3. **Клиенты** — создайте пользователя: email обязателен; группа, лимиты
   скорости, лимит трафика (ГБ), срок действия — по умолчанию берутся из
   **Настройки → Клиенты по умолчанию**. В карточке клиента доступны ссылки,
   ссылка подписки, `sing-box`-профиль, сброс трафика и перевыпуск токена.
4. **Ноды** — статус, версия ядер, инбаунды; добавление новой ноды выдаёт
   команду установки и токен (показываются один раз).
5. **Инбаунды** — порты, SNI, Reality-ключи, obfs для Hysteria2 и т. д.
6. **Домены / Аккаунты / Настройки / Аудит** — домены и их роли, реселлеры с
   лимитами, общие настройки, журнал действий.

## Настройки и файлы

| Что | Где |
|-----|-----|
| Бинарники | `/usr/local/bin/flame`, `/usr/local/bin/flame-node` |
| Опубликованные бинарники для `/download/` | `/opt/flame/bin/` |
| Настройки systemd | `/etc/flame/panel.env`, `/etc/flame/node.env` |
| Службы | `/etc/systemd/system/flame.service`, `flame-node.service` |
| База панели, сертификаты ACME | `/var/lib/flame/flame.db`, `/var/lib/flame/certs/` |
| Данные ноды (конфиг sing-box, ключи WG, сертификаты, логи) | `/var/lib/flame-node/` |
| Журнал установки | `/var/log/flame-install.log` |
| Журналы служб | `journalctl -u flame -f`, `journalctl -u flame-node -f` |
| PPP для SSTP | `/etc/ppp/chap-secrets` (блок Flame), `/etc/ppp/options.sstpd` |

### Переменные окружения панели (`panel.env`)

| Переменная | По умолчанию | Назначение |
|------------|--------------|------------|
| `FLAME_DATA_DIR` | `./data` | Каталог данных (SQLite, кэш сертификатов) |
| `FLAME_BIN_DIR` | `<data>/bin` | Каталог для `/download/*` |
| `FLAME_ACME` | `false` | Включить HTTPS с Let's Encrypt (autocert) |
| `FLAME_ACME_EMAIL` | — | Email для ACME |
| `FLAME_ACME_STAGING` | `false` | Тестовый ACME (staging) |
| `FLAME_HTTP_ADDR` | `:80` | HTTP-порт для ACME HTTP-01 и редиректа на HTTPS |
| `FLAME_HTTPS_ADDR` | `:2053` | HTTPS-порт панели |
| `FLAME_LISTEN` | `:8080` | HTTP-порт панели, когда TLS выключен (разработка / за reverse proxy) |
| `FLAME_SSL_CERT`, `FLAME_SSL_KEY` | — | Статический сертификат вместо ACME |
| `FLAME_DOMAIN` | — | Основной домен панели |
| `FLAME_SUB_DOMAIN` | — | Основной домен подписок |
| `FLAME_NODE_DOMAIN` | — | Домен локальной ноды (bootstrap) |
| `FLAME_ADMIN_USER`, `FLAME_ADMIN_PASSWORD` | `admin`, генерируется | Первый администратор (только при пустой базе) |
| `FLAME_PANEL_URL`, `FLAME_SUB_URL` | — | Базовые URL для ссылок и подписок |
| `FLAME_SUB_PORT` | `0` | Публичный HTTPS-порт в ссылке подписки, если не 443 |
| `FLAME_BOOTSTRAP_NODE_TOKEN`, `FLAME_BOOTSTRAP_NODE_NAME` | —, `local` | Создать локальную ноду при первом запуске |
| `FLAME_BOOTSTRAP_SSTP` | `false` | Добавить SSTP-инбаунд в стандартный набор |

### Переменные окружения ноды (`node.env`)

| Переменная | По умолчанию | Назначение |
|------------|--------------|------------|
| `FLAME_PANEL_URL` | — | URL панели (обязательно) |
| `FLAME_NODE_TOKEN` | — | Токен ноды (обязательно) |
| `FLAME_NODE_DATA_DIR` | `./node-data` | Каталог данных ноды |
| `FLAME_NODE_POLL_INTERVAL` | `8s` | Период опроса панели |
| `FLAME_NODE_CERT_DOMAIN` | адрес ноды | Домен для сертификата |
| `FLAME_NODE_ACME` | `false` | Выпускать сертификат самостоятельно (autocert), иначе получать с панели |
| `FLAME_NODE_ACME_EMAIL`, `FLAME_NODE_ACME_PORT` | `FLAME_ACME_EMAIL`, `:80` | Параметры собственного ACME ноды |
| `FLAME_NODE_INSECURE` | `false` | Не проверять TLS панели (отладка) |
| `FLAME_SINGBOX_BIN`, `FLAME_SSTP_BIN` | `sing-box`, `sstpd` | Пути к бинарникам |
| `FLAME_WG_BIN`, `FLAME_IP_BIN`, `FLAME_PPPD_PEER_FILE` | `wg`, `ip`, `/etc/ppp/chap-secrets` | Утилиты и файл PPP |
| `FLAME_NODE_CLASH_ADDR`, `FLAME_NODE_V2RAY_ADDR` | `127.0.0.1:19090`, `127.0.0.1:19091` | Локальные адреса Clash API и gRPC-статистики sing-box |
| `FLAME_NODE_NO_WIREGUARD`, `FLAME_NODE_NO_SSTP` | `false` | Отключить соответствующий движок на ноде |

Переменные задаются в `KEY="value"` (файлы читает systemd). После правки:
`systemctl restart flame` или `systemctl restart flame-node`.

## Безопасность

- Сессия панели — cookie `flame_session` (`HttpOnly`, `SameSite=Lax`); все
  изменяющие запросы к API панели и агента требуют заголовок
  `X-Requested-With: flame` (защита от CSRF).
- Запросы к API и подпискам принимаются только на зарегистрированные домены с
  соответствующей ролью (запросы с loopback-адресов разрешены).
- Токены нод хранятся как SHA-256-хэш и показываются один раз; при утечке
  перевыпустите токен в панели (**Ноды → Перевыпустить токен**) и обновите
  `FLAME_NODE_TOKEN` на ноде.
- Пароли аккаунтов — bcrypt; сессии истекают, при отключении аккаунта его сессии
  удаляются.
- `/etc/flame/*.env` создаются с правами `0600`; в `panel.env` лежит начальный
  пароль администратора — смените пароль в панели и удалите строку
  `FLAME_ADMIN_PASSWORD`.

## Разработка

Нужен Go 1.27+ (если `go` не в PATH, добавьте `%LOCALAPPDATA%\Programs\Go\bin`).

```bash
go build ./...            # сборка
go vet ./...              # статический анализ
go test ./...             # тесты (store/api, protocol, node, интеграция агента)
make build                # нативные бинарники в bin/
make release              # Linux amd64/arm64 бинарники в bin/
```

Запуск панели в режиме разработки (HTTP, без ACME):

```powershell
$env:FLAME_DATA_DIR = ".\data"; $env:FLAME_LISTEN = ":8080"
$env:FLAME_ADMIN_USER = "admin"; $env:FLAME_ADMIN_PASSWORD = "devpassword123"
go run ./cmd/flame
```

Агент ноды локально (панель на `http://127.0.0.1:8080`, токен из ответа
`POST /api/v1/nodes` или `FLAME_BOOTSTRAP_NODE_TOKEN`):

```powershell
$env:FLAME_PANEL_URL = "http://127.0.0.1:8080"; $env:FLAME_NODE_TOKEN = "<токен>"
$env:FLAME_NODE_DATA_DIR = ".\node-data"; $env:FLAME_NODE_NO_SSTP = "true"
$env:FLAME_NODE_NO_WIREGUARD = "true"; $env:FLAME_SINGBOX_BIN = "<путь к sing-box>"
go run ./cmd/flame-node
```

Структура проекта:

| Каталог | Назначение |
|---------|------------|
| `cmd/flame`, `cmd/flame-node` | Точки входа панели и агента ноды |
| `internal/store` | SQLite-хранилище: аккаунты, клиенты, группы, ноды, инбаунды, домены, трафик, аудит |
| `internal/protocol` | Желаемое состояние, провижининг инбаундов, рендер конфигов sing-box (сервер и клиент), подписки и ссылки |
| `internal/api` | HTTP API панели, подписки, эндпоинты агента, ACME-менеджер, раздача установщика и бинарников |
| `internal/node` | Агент ноды: sing-box, WireGuard, SSTP, шейперы скорости, gRPC-статистика, сертификаты |
| `internal/web/dist` | Встроенный веб-интерфейс (`index.html`, `style.css`, `app.js`) и `install.sh` |
| `deploy/` | Примеры unit-файлов systemd (установщик создаёт их сам) |
| `Makefile` | Сборка, тесты, кросс-компиляция релиза |
