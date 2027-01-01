# Настройка криптоподписи baseline, CI и серверной аттестации

## 1. Почему сам GitHub не заменяет сервер отчётов
`MrDEDushk4/gcheck` — публичный репозиторий со статическим хостингом (GitHub Pages).
Хранить в клиентском `.exe` GitHub-токен (PAT) для загрузки отчётов **нельзя**: любой пользователь
извлечёт токен из бинарника.

Поэтому архитектура разделена на три слоя:
1. **GitHub (`MrDEDushk4/gcheck`)**: хранит код, релизы, `SHA256SUMS.txt`, статический `docs/r.html`
   и **подписанные** эталонные базы `baselines/*.txt` + `baselines/*.txt.sig`.
2. **GitHub Actions (`.github/workflows/ci.yml`)**: проверяет синтаксис и сборку, сверяет `.sig`-подписи,
   публикует релизы с `SHA256SUMS.txt` и Artifact Attestations (`actions/attest-build-provenance`).
3. **Cloudflare Worker (`server/`)** *(опционально)*: отдельный бесплатный HTTPS-бэкенд для выдачи
   одноразовых `nonce` и приёма отчётов без сторонних сокращателей.

---

## 2. Включение ECDSA P-256 подписи эталонных баз (рекомендуется)

Подпись проверяется нативно через Windows CNG (`bcrypt`) — без сторонних библиотек.

1. Сгенерируйте пару ключей **ВНЕ репозитория** (скрипт откажется писать приватный ключ внутрь папки проекта):
   ```powershell
   .\tools\sign_baselines.ps1 -GenerateKey `
       -PrivateKeyOut "$HOME\.gcheck_keys\baseline_p256.key" `
       -PublicKeyHeaderOut ".\src\baseline_pubkey.hpp"
   ```
   Скрипт автоматически выставит `kBaselineSigningPubKeyEnabled = true` и запишет 64-байтный публичный ключ `X || Y` в `src/baseline_pubkey.hpp`.

2. Подпишите все текущие `baselines/*.txt`:
   ```powershell
   .\tools\sign_baselines.ps1 -Sign `
       -PrivateKeyPath "$HOME\.gcheck_keys\baseline_p256.key" `
       -BaselinesDir ".\baselines"
   ```

3. Проверьте подписи локально:
   ```powershell
   .\tools\sign_baselines.ps1 -Verify `
       -BaselinesDir ".\baselines" `
       -PublicKeyHeader ".\src\baseline_pubkey.hpp"
   ```

4. Закоммитьте **только** `src/baseline_pubkey.hpp` и `baselines/*.txt.sig` (приватный ключ храните в менеджере паролей / офлайн-бэкапе) и пересоберите релиз (`build.bat`).

После включения `kBaselineSigningPubKeyEnabled = true` клиент работает в режиме **fail-closed**: при отсутствии или неверной `.sig`-подписи скачанная база отклоняется, даже если сам GitHub-репозиторий или прокси скомпрометированы.

---

## 3. Развёртывание опционального сервера аттестации (`server/`)

```bash
cd server
npx wrangler kv namespace create GCHECK_KV
# Вставьте полученный id в server/wrangler.toml
npx wrangler secret put ADMIN_TOKEN
npx wrangler deploy
```

Ограничения MVP-воркера:
- KV работает в режиме eventual consistency — для строгой защиты от одновременной двойной отправки одного `nonce` перенесите проверку состояния сессии в Cloudflare **Durable Object**.
- Даже с сервером клиентский чекер на ПК с правами локального администратора теоретически может быть модифицирован/пересобран: сервер надёжно защищает от подделки отчётов «задним числом», повторного использования старых отчётов и подмены при пересылке.
