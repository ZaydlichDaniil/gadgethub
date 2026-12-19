# GadgetHub - інтернет-магазин аксесуарів
# ВЕРСІЯ 2 (після виправлень). Усунено всі вразливості першого пентесту.
import os
import json
import base64
import hashlib
import hmac
import sqlite3
import secrets
from datetime import datetime
from functools import wraps
from urllib.parse import urlparse

from flask import (Flask, render_template, request, redirect, session, url_for,
                   g, abort, flash)
from werkzeug.security import generate_password_hash, check_password_hash
from flask_wtf import CSRFProtect
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

app = Flask(__name__)
# [T11] Ключ береться з оточення; якщо не заданий — генерується випадковий (не словниковий).
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
# [T18/T19] Безпечні атрибути сесійної cookie.
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("FLASK_ENV") == "production",
)

# [T14] Глобальний CSRF-захист усіх POST-форм.
csrf = CSRFProtect(app)
# [T19 brute force] Обмеження частоти запитів.
limiter = Limiter(get_remote_address, app=app, default_limits=[])

DB_PATH = os.path.join(os.path.dirname(__file__), "shop.db")

LIQPAY_PUBLIC = os.environ.get("LIQPAY_PUBLIC_KEY", "")
LIQPAY_PRIVATE = os.environ.get("LIQPAY_PRIVATE_KEY", "")
SITE_URL = os.environ.get("SITE_URL", "http://127.0.0.1:5000")


# ---------------- база даних ----------------
def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(e=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    db = sqlite3.connect(DB_PATH)
    db.executescript("""
    CREATE TABLE IF NOT EXISTS users(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE, email TEXT, password TEXT, role TEXT DEFAULT 'user');
    CREATE TABLE IF NOT EXISTS products(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT, description TEXT, price REAL, icon TEXT);
    CREATE TABLE IF NOT EXISTS reviews(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        product_id INTEGER, username TEXT, text TEXT, created TEXT);
    CREATE TABLE IF NOT EXISTS orders(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER, product_id INTEGER, product_name TEXT,
        amount REAL, status TEXT, created TEXT, address TEXT);
    """)
    if db.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0:
        # [T10] Початкові паролі беруться з оточення або генеруються й виводяться в лог один раз.
        admin_pw = os.environ.get("ADMIN_PASSWORD") or secrets.token_urlsafe(12)
        user_pw = os.environ.get("USER_PASSWORD") or secrets.token_urlsafe(12)
        # [T09] Надійне хешування (PBKDF2/scrypt із сіллю) замість MD5.
        db.execute("INSERT INTO users(username,email,password,role) VALUES(?,?,?,?)",
                   ("admin", "admin@gadgethub.ua", generate_password_hash(admin_pw), "admin"))
        db.execute("INSERT INTO users(username,email,password,role) VALUES(?,?,?,?)",
                   ("user", "user@gadgethub.ua", generate_password_hash(user_pw), "user"))
        if not os.environ.get("ADMIN_PASSWORD"):
            print(f"[init] згенеровано admin / {admin_pw}")
            print(f"[init] згенеровано user  / {user_pw}")
        items = [
            ("Бездротові навушники Pulse", "Bluetooth 5.3, шумозаглушення, до 30 год роботи.", 1299, "🎧"),
            ("Павербанк Volt 20000", "20000 мА·год, швидка зарядка 65 Вт, USB-C.", 899, "🔋"),
            ("Механічна клавіатура Strike", "Hot-swap, RGB-підсвітка, перемикачі Red.", 2199, "⌨️"),
            ("Миша Glide Pro", "Сенсор 26000 DPI, вага 58 г, бездротова.", 1499, "🖱️"),
            ("Смарт-годинник Orbit", "AMOLED 1.4\", пульсометр, GPS, NFC.", 3499, "⌚"),
            ("USB-C хаб Nexus 7в1", "HDMI 4K, 3×USB 3.0, SD, PD 100 Вт.", 749, "🔌"),
        ]
        db.executemany("INSERT INTO products(name,description,price,icon) VALUES(?,?,?,?)", items)
        db.execute("INSERT INTO reviews(product_id,username,text,created) VALUES(1,'user','Звук чудовий, рекомендую!',?)",
                   (datetime.now().strftime("%d.%m.%Y %H:%M"),))
    db.commit()
    db.close()


def current_user():
    if "user_id" in session:
        return get_db().execute("SELECT * FROM users WHERE id=?", (session["user_id"],)).fetchone()
    return None


@app.context_processor
def inject_user():
    return {"user": current_user()}


def login_required(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        if "user_id" not in session:
            return redirect(url_for("login", next=request.path))
        return f(*args, **kwargs)
    return wrapper


# [T05/T06] Перевірка ролі admin для всіх адмін-дій.
def admin_required(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        u = current_user()
        if not u:
            return redirect(url_for("login", next=request.path))
        if u["role"] != "admin":
            abort(403)
        return f(*args, **kwargs)
    return wrapper


# [T18/T19] Заголовки безпеки для кожної відповіді.
@app.after_request
def security_headers(resp):
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self'; style-src 'self'; "
        "img-src 'self' data:; form-action 'self' https://www.liqpay.ua; "
        "frame-ancestors 'none'; base-uri 'self'")
    resp.headers.pop("Server", None)
    return resp


@app.errorhandler(403)
def e403(e):
    return render_template("error.html", code=403, msg="Доступ заборонено"), 403


@app.errorhandler(404)
def e404(e):
    return render_template("error.html", code=404, msg="Сторінку не знайдено"), 404


@app.errorhandler(500)
def e500(e):
    return render_template("error.html", code=500, msg="Внутрішня помилка сервера"), 500


# ---------------- LiqPay ----------------
def liqpay_sign(data):
    raw = (LIQPAY_PRIVATE + data + LIQPAY_PRIVATE).encode()
    return base64.b64encode(hashlib.sha1(raw).digest()).decode()


def liqpay_encode(params):
    data = base64.b64encode(json.dumps(params).encode()).decode()
    return data, liqpay_sign(data)


# ---------------- сторінки ----------------
@app.route("/")
def index():
    q = request.args.get("q", "")
    db = get_db()
    # [T02] Параметризований запит замість конкатенації.
    if q:
        products = db.execute("SELECT * FROM products WHERE name LIKE ?", ("%" + q + "%",)).fetchall()
    else:
        products = db.execute("SELECT * FROM products").fetchall()
    return render_template("index.html", products=products, q=q)


@app.route("/product/<int:pid>", methods=["GET", "POST"])
def product(pid):
    db = get_db()
    if request.method == "POST":
        u = current_user()
        if not u:
            return redirect(url_for("login"))
        text = request.form.get("text", "").strip()[:1000]
        if text:
            db.execute("INSERT INTO reviews(product_id,username,text,created) VALUES(?,?,?,?)",
                       (pid, u["username"], text, datetime.now().strftime("%d.%m.%Y %H:%M")))
            db.commit()
        return redirect(url_for("product", pid=pid))
    p = db.execute("SELECT * FROM products WHERE id=?", (pid,)).fetchone()
    if not p:
        abort(404)
    reviews = db.execute("SELECT * FROM reviews WHERE product_id=? ORDER BY id DESC", (pid,)).fetchall()
    return render_template("product.html", p=p, reviews=reviews)


@app.route("/register", methods=["GET", "POST"])
@limiter.limit("10 per hour", methods=["POST"])
def register():
    error = None
    if request.method == "POST":
        username = request.form.get("username", "").strip()[:40]
        email = request.form.get("email", "").strip()[:120]
        password = request.form.get("password", "")
        # [T05] Роль НЕ береться з форми — завжди 'user'.
        if len(username) < 3 or len(password) < 8:
            error = "Логін від 3 символів, пароль від 8 символів"
        else:
            try:
                db = get_db()
                db.execute("INSERT INTO users(username,email,password,role) VALUES(?,?,?,?)",
                           (username, email, generate_password_hash(password), "user"))
                db.commit()
                return redirect(url_for("login"))
            except sqlite3.IntegrityError:
                error = "Користувач з таким логіном вже існує"
    return render_template("register.html", error=error)


@app.route("/login", methods=["GET", "POST"])
@limiter.limit("5 per minute; 30 per hour", methods=["POST"])
def login():
    error = None
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        # [T01] Параметризований запит; [T09] перевірка хешу.
        u = get_db().execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
        if u and check_password_hash(u["password"], password):
            session.clear()
            session["user_id"] = u["id"]
            return redirect(safe_next(request.args.get("next")))
        error = "Невірний логін або пароль"
    return render_template("login.html", error=error)


# [T17] Дозволяємо лише локальні шляхи, зовнішні URL відкидаємо.
def safe_next(target):
    if not target:
        return url_for("index")
    u = urlparse(target)
    if u.scheme or u.netloc or not target.startswith("/"):
        return url_for("index")
    return target


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("index"))


@app.route("/buy/<int:pid>", methods=["POST"])
@login_required
def buy(pid):
    db = get_db()
    p = db.execute("SELECT * FROM products WHERE id=?", (pid,)).fetchone()
    if not p:
        abort(404)
    # [T12] Сума береться з БД, а не з форми; користувач не впливає на ціну.
    amount = float(p["price"])
    address = request.form.get("address", "").strip()[:200]
    cur = db.execute("INSERT INTO orders(user_id,product_id,product_name,amount,status,created,address) "
                     "VALUES(?,?,?,?,?,?,?)",
                     (session["user_id"], pid, p["name"], amount, "pending",
                      datetime.now().strftime("%d.%m.%Y %H:%M"), address))
    db.commit()
    order_id = cur.lastrowid
    params = {
        "version": 3, "public_key": LIQPAY_PUBLIC, "action": "pay",
        "amount": amount, "currency": "UAH",
        "description": "GadgetHub: " + p["name"],
        "order_id": "gh-" + str(order_id), "sandbox": 1,
        "result_url": SITE_URL + "/order/" + str(order_id),
        "server_url": SITE_URL + "/pay/callback",
    }
    data, sign = liqpay_encode(params)
    return render_template("pay.html", data=data, signature=sign, p=p, amount=amount, order_id=order_id)


# [T14] Callback без CSRF-токена (зовнішній сервіс), але з обов'язковою перевіркою підпису.
@csrf.exempt
@app.route("/pay/callback", methods=["POST"])
def pay_callback():
    data = request.form.get("data", "")
    signature = request.form.get("signature", "")
    # [T13] Перевірка підпису LiqPay — підроблений callback відхиляється.
    if not LIQPAY_PRIVATE or not hmac.compare_digest(signature, liqpay_sign(data)):
        abort(400)
    try:
        info = json.loads(base64.b64decode(data))
        order_id = int(str(info["order_id"]).replace("gh-", ""))
    except (ValueError, KeyError, json.JSONDecodeError):
        abort(400)
    db = get_db()
    o = db.execute("SELECT * FROM orders WHERE id=?", (order_id,)).fetchone()
    # [T13] Звіряємо суму з замовленням у БД.
    if not o or abs(float(info.get("amount", 0)) - float(o["amount"])) > 0.01:
        abort(400)
    status = "paid" if info.get("status") in ("success", "sandbox") else str(info.get("status"))[:20]
    db.execute("UPDATE orders SET status=? WHERE id=?", (status, order_id))
    db.commit()
    return "OK"


@app.route("/orders")
@login_required
def orders():
    rows = get_db().execute("SELECT * FROM orders WHERE user_id=? ORDER BY id DESC", (session["user_id"],)).fetchall()
    return render_template("orders.html", orders=rows)


@app.route("/order/<int:oid>")
@login_required
def order(oid):
    u = current_user()
    o = get_db().execute("SELECT orders.*, users.username, users.email FROM orders "
                         "JOIN users ON users.id = orders.user_id WHERE orders.id=?", (oid,)).fetchone()
    if not o:
        abort(404)
    # [T07] Власник замовлення або адмін; інакше 403.
    if o["user_id"] != u["id"] and u["role"] != "admin":
        abort(403)
    return render_template("order.html", o=o)


@app.route("/admin")
@admin_required
def admin():
    db = get_db()
    return render_template("admin.html",
                           users=db.execute("SELECT id,username,email,role FROM users").fetchall(),
                           orders=db.execute("SELECT * FROM orders ORDER BY id DESC").fetchall(),
                           products=db.execute("SELECT * FROM products").fetchall())


@app.route("/admin/product/add", methods=["POST"])
@admin_required
def admin_add_product():
    db = get_db()
    try:
        price = max(0.0, float(request.form.get("price", 0)))
    except ValueError:
        price = 0.0
    db.execute("INSERT INTO products(name,description,price,icon) VALUES(?,?,?,?)",
               (request.form.get("name", "").strip()[:100], request.form.get("description", "").strip()[:300],
                price, request.form.get("icon", "📦")[:8]))
    db.commit()
    return redirect(url_for("admin"))


# [T15] Видалення лише через POST + CSRF-токен (не GET).
@app.route("/admin/product/delete/<int:pid>", methods=["POST"])
@admin_required
def admin_delete_product(pid):
    db = get_db()
    db.execute("DELETE FROM products WHERE id=?", (pid,))
    db.commit()
    return redirect(url_for("admin"))


# [T08] Ендпойнт із даними користувачів доступний лише адміну і без поля password.
@app.route("/api/users")
@admin_required
def api_users():
    rows = get_db().execute("SELECT id,username,email,role FROM users").fetchall()
    return {"users": [dict(r) for r in rows]}


@app.errorhandler(429)
def e429(e):
    return render_template("error.html", code=429, msg="Забагато запитів. Спробуйте пізніше."), 429


init_db()

if __name__ == "__main__":
    # [T16] debug вимкнено; у проді працює gunicorn.
    app.run(host="127.0.0.1", port=int(os.environ.get("PORT", 5000)), debug=False)
