# GadgetHub — захищений інтернет-магазин (Flask + LiqPay)

Навчальний проєкт: сайт з фронтендом і бекендом, двома ролями (user / admin),
оплатою LiqPay, пройдений пентест і виправлення.

## Локальний запуск

```bash
pip install -r requirements.txt
export SECRET_KEY=$(python -c "import secrets;print(secrets.token_hex(32))")
export ADMIN_PASSWORD='ваш-пароль-адміна'
export USER_PASSWORD='ваш-пароль-користувача'
export LIQPAY_PUBLIC_KEY='sandbox_i...'      # з кабінету LiqPay
export LIQPAY_PRIVATE_KEY='sandbox_...'
python app.py          # http://127.0.0.1:5000
```

Облікові записи: `admin` і `user` (паролі — зі змінних середовища вище;
якщо не задані, згенерований пароль друкується в консоль один раз під час першого старту).

## Як отримати ключі LiqPay (тестовий режим)

1. Зареєструватися на https://www.liqpay.ua та увійти.
2. Створити компанію/мерчант → розділ **API** (Налаштування → Ключі).
3. Скопіювати **Public key** і **Private key**. Для навчання вистачає sandbox —
   у коді вже стоїть `"sandbox": 1`, гроші не списуються.
4. Вписати ключі у змінні `LIQPAY_PUBLIC_KEY` / `LIQPAY_PRIVATE_KEY`.

## Розгортання на Render.com (безкоштовно)

1. Залити цю папку (`v2`) у публічний репозиторій на GitHub.
2. На https://render.com → **New → Web Service** → під'єднати репозиторій.
3. Render сам підхопить `render.yaml`. Інакше вручну:
   - Build: `pip install -r requirements.txt`
   - Start: `gunicorn app:app --bind 0.0.0.0:$PORT`
4. У вкладці **Environment** додати змінні:
   `ADMIN_PASSWORD`, `USER_PASSWORD`, `LIQPAY_PUBLIC_KEY`, `LIQPAY_PRIVATE_KEY`,
   `SITE_URL` (напр. `https://gadgethub.onrender.com`), `FLASK_ENV=production`.
   `SECRET_KEY` Render згенерує сам.
5. Після деплою у LiqPay вказати `server_url` = `<SITE_URL>/pay/callback`.

Альтернатива — Railway або Fly.io; у комплекті є `Dockerfile` і `Procfile`.

## Що виправлено після пентесту
Див. звіт `Звіт_пентест_GadgetHub.docx` (розділ 6). Коротко: параметризовані
SQL-запити, екранування виводу + CSP, перевірка ролей і власника, scrypt-хеші
паролів, перевірка підпису LiqPay, CSRF-токени, заголовки безпеки, rate limiting.
