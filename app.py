# GadgetHub - інтернет-магазин аксесуарів
# ВЕРСІЯ 2 (після виправлень). Усунено всі вразливості першого пентесту.
import os
import json
import time
import hashlib
import hmac
import urllib.request
import sqlite3
import secrets
from datetime import datetime
from functools import wraps
from urllib.parse import urlparse

from flask import (Flask, render_template, request, redirect, session, url_for,
                   g, abort, flash, jsonify)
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

# Платіжна система WayForPay. За замовчуванням — публічний ТЕСТОВИЙ мерчант WayForPay
# (дані з офіційної документації, реальні гроші не списуються). Для бойового режиму
# власні merchantAccount/secretKey задаються змінними середовища.
WFP_MERCHANT = os.environ.get("WAYFORPAY_MERCHANT", "test_merch_n1")
WFP_SECRET = os.environ.get("WAYFORPAY_SECRET", "flk3409refn54t54t*FNJRET")
WFP_PAY_URL = "https://secure.wayforpay.com/pay"
WFP_API_URL = "https://api.wayforpay.com/api"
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
        amount REAL, status TEXT, created TEXT, address TEXT, pay_ref TEXT);
    """)
    try:  # міграція старої БД
        db.execute("ALTER TABLE orders ADD COLUMN pay_ref TEXT")
    except sqlite3.OperationalError:
        pass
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
    # same-origin: Referer не витікає на сторонні сайти, але надсилається на власний домен
    # (Flask-WTF на HTTPS перевіряє Referer як частину CSRF-захисту).
    resp.headers["Referrer-Policy"] = "same-origin"
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self'; style-src 'self'; "
        "img-src 'self' data:; form-action 'self' https://secure.wayforpay.com; "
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


# ---------------- WayForPay ----------------
def wfp_sign(*parts):
    """HMAC-MD5 підпис WayForPay: значення через ';', ключ — secretKey мерчанта."""
    msg = ";".join(str(p) for p in parts).encode("utf-8")
    return hmac.new(WFP_SECRET.encode("utf-8"), msg, hashlib.md5).hexdigest()


def wfp_check_status(order_ref):
    """[T13] Сервер сам запитує у WayForPay реальний статус платежу (server-to-server).
    Повертає dict з відповіддю або None, якщо відповідь не пройшла перевірку підпису."""
    body = json.dumps({
        "transactionType": "CHECK_STATUS", "merchantAccount": WFP_MERCHANT,
        "orderReference": order_ref, "apiVersion": 1,
        "merchantSignature": wfp_sign(WFP_MERCHANT, order_ref),
    }).encode()
    req = urllib.request.Request(WFP_API_URL, data=body, headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            info = json.loads(r.read().decode())
    except Exception:
        return None
    expected = wfp_sign(info.get("merchantAccount", ""), info.get("orderReference", ""),
                        info.get("amount", ""), info.get("currency", ""), info.get("authCode", ""),
                        info.get("cardPan", ""), info.get("transactionStatus", ""), info.get("reasonCode", ""))
    if not hmac.compare_digest(str(info.get("merchantSignature", "")), expected):
        return None
    return info


def apply_payment(o, info):
    """Оновлює статус замовлення за перевіреною відповіддю WayForPay (сума звіряється з БД)."""
    if not info or info.get("orderReference") != o["pay_ref"]:
        return False
    try:
        paid_amount = float(info.get("amount", 0))
    except (TypeError, ValueError):
        return False
    if abs(paid_amount - float(o["amount"])) > 0.01 or info.get("currency") != "UAH":
        return False
    st = info.get("transactionStatus", "")
    status = "paid" if st == "Approved" else ("declined" if st in ("Declined", "Expired") else "pending")
    db = get_db()
    db.execute("UPDATE orders SET status=? WHERE id=?", (status, o["id"]))
    db.commit()
    return status == "paid"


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
    # Унікальний ідентифікатор платежу (зберігається в БД — callback приймається лише для нього).
    order_ref = "GADGETHUB-%d-%s" % (order_id, secrets.token_hex(6))
    db.execute("UPDATE orders SET pay_ref=? WHERE id=?", (order_ref, order_id))
    db.commit()
    domain = urlparse(SITE_URL).hostname or "localhost"
    order_date = int(time.time())
    amount_s = "%.2f" % amount
    pname = "GadgetHub: " + p["name"]
    fields = {
        "merchantAccount": WFP_MERCHANT, "merchantAuthType": "SimpleSignature",
        "merchantDomainName": domain, "orderReference": order_ref, "orderDate": order_date,
        "amount": amount_s, "currency": "UAH",
        "productName[]": pname, "productCount[]": 1, "productPrice[]": amount_s,
        "returnUrl": SITE_URL + "/pay/return/" + str(order_id),
        "serviceUrl": SITE_URL + "/pay/callback",
        "language": "UA",
    }
    fields["merchantSignature"] = wfp_sign(WFP_MERCHANT, domain, order_ref, order_date,
                                           amount_s, "UAH", pname, 1, amount_s)
    return render_template("pay.html", fields=fields, action=WFP_PAY_URL, p=p, amount=amount,
                           order_id=order_id)


# [T14] serviceUrl викликає сервер WayForPay, тому CSRF-токена немає — замість нього
# обов'язкова перевірка підпису + повторна перевірка статусу запитом до API WayForPay.
@csrf.exempt
@app.route("/pay/callback", methods=["POST"])
def pay_callback():
    try:
        info = json.loads(request.get_data(as_text=True) or "{}")
    except json.JSONDecodeError:
        abort(400)
    if not isinstance(info, dict):
        abort(400)
    # [T13] Перевірка підпису callback — підроблений запит відхиляється.
    expected = wfp_sign(info.get("merchantAccount", ""), info.get("orderReference", ""),
                        info.get("amount", ""), info.get("currency", ""), info.get("authCode", ""),
                        info.get("cardPan", ""), info.get("transactionStatus", ""), info.get("reasonCode", ""))
    if not hmac.compare_digest(str(info.get("merchantSignature", "")), expected):
        abort(400)
    ref = str(info.get("orderReference", ""))
    o = get_db().execute("SELECT * FROM orders WHERE pay_ref=?", (ref,)).fetchone()
    if not o:
        abort(400)
    # [T13] Статусу з callback не довіряємо: підтверджуємо його прямим запитом до WayForPay.
    apply_payment(o, wfp_check_status(ref))
    now = int(time.time())
    return jsonify({"orderReference": ref, "status": "accept", "time": now,
                    "signature": wfp_sign(ref, "accept", now)})


# Після оплати WayForPay повертає покупця POST-запитом на returnUrl.
# Стан змінюється лише за перевіреною відповіддю API WayForPay, далі — редірект на замовлення.
@csrf.exempt
@app.route("/pay/return/<int:oid>", methods=["GET", "POST"])
def pay_return(oid):
    o = get_db().execute("SELECT * FROM orders WHERE id=?", (oid,)).fetchone()
    if o and o["pay_ref"] and o["status"] != "paid":
        apply_payment(o, wfp_check_status(o["pay_ref"]))
    return redirect(url_for("order", oid=oid), code=303)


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
