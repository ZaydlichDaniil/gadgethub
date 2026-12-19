# GadgetHub — захищений інтернет-магазин (Flask + WayForPay)

Навчальний проєкт: сайт з фронтендом і бекендом, двома ролями (user / admin),
оплатою через WayForPay, пройдений пентест і виправлення.

Сайт: https://gadgethub-jfwj.onrender.com

## Локальний запуск

```bash
pip install -r requirements.txt
export SECRET_KEY=$(python -c "import secrets;print(secrets.token_hex(32))")
export ADMIN_PASSWORD='ваш-пароль-адміна'
export USER_PASSWORD='ваш-пароль-користувача'
python app.py          # http://127.0.0.1:5000
```

Облікові записи: `admin` і `user` (паролі — зі змінних середовища вище;
якщо не задані, згенерований пароль друкується в консоль один раз під час першого старту).

## Оплата WayForPay (тестовий режим)

За замовчуванням використовується **публічний тестовий мерчант WayForPay**
(`test_merch_n1`, дані з офіційної документації) — реєстрація не потрібна,
реальні гроші не списуються. Для бойового режиму задайте власні
`WAYFORPAY_MERCHANT` і `WAYFORPAY_SECRET` у змінних середовища.

Схема оплати:
1. `/buy/<id>` — сума береться з БД, формується підписана (HMAC-MD5) форма WayForPay.
2. Покупець платить на `secure.wayforpay.com`.
3. WayForPay надсилає callback на `/pay/callback` і повертає покупця на `/pay/return/<id>`.
4. Статус «оплачено» ставиться **лише** після перевірки підпису і прямого запиту
   `CHECK_STATUS` до API WayForPay зі звіркою суми та ідентифікатора платежу.

## Розгортання на Render.com (безкоштовно)

1. Публічний репозиторій GitHub → https://render.com → **New → Blueprint** → URL репозиторію.
2. Render підхопить `render.yaml` (gunicorn, `SECRET_KEY` генерується автоматично).
3. У **Environment** задати `ADMIN_PASSWORD`, `USER_PASSWORD`, `SITE_URL`
   (напр. `https://gadgethub-jfwj.onrender.com`).

Альтернатива — Railway або Fly.io; у комплекті є `Dockerfile` і `Procfile`.

## Що виправлено після пентесту
Див. звіт (розділ 6). Коротко: параметризовані SQL-запити, екранування виводу + CSP,
перевірка ролей і власника, scrypt-хеші паролів, перевірка підпису платежу та
підтвердження статусу через API платіжної системи, CSRF-токени, заголовки безпеки,
rate limiting.
