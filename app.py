from flask import Flask, render_template, redirect, url_for, request, flash
from flask_sqlalchemy import SQLAlchemy
from flask_login import (
    LoginManager, UserMixin, login_user, login_required,
    logout_user, current_user
)
from werkzeug.security import generate_password_hash, check_password_hash
from functools import wraps

app = Flask(__name__)
app.config["SECRET_KEY"] = "supersecretkey"
app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///shop.db"
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False

db = SQLAlchemy(app)

login_manager = LoginManager(app)
login_manager.login_view = "login"

# ------------------ MODELS ------------------
class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(150), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    is_admin = db.Column(db.Boolean, default=False)

class Product(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(160), nullable=False)
    price = db.Column(db.Float, nullable=False)
    description = db.Column(db.Text, nullable=True)

@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))

# ------------------ HELPERS ------------------
def admin_required(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        if not current_user.is_authenticated:
            return login_manager.unauthorized()
        if not current_user.is_admin:
            flash("You are not authorized to access admin actions.", "danger")
            return redirect(url_for("products"))
        return f(*args, **kwargs)
    return wrapper

# ------------------ STARTUP (DB + SEED ADMIN) ------------------
with app.app_context():
    db.create_all()
    # Seed admin if not exists
    admin_email = "admin@example.com"
    admin = User.query.filter_by(email=admin_email).first()
    if not admin:
        admin = User(
            email=admin_email,
            password_hash=generate_password_hash("admin123", method="pbkdf2:sha256"),
            is_admin=True,
        )
        db.session.add(admin)
        db.session.commit()

# ------------------ ROUTES ------------------
@app.route("/")
def products():
    items = Product.query.order_by(Product.id.desc()).all()
    return render_template("products.html", items=items)

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form.get("email", "").strip()
        password = request.form.get("password", "")
        user = User.query.filter_by(email=email).first()
        if user and check_password_hash(user.password_hash, password):
            login_user(user)
            flash("Logged in successfully.", "success")
            return redirect(url_for("products"))
        flash("Invalid email or password.", "danger")
    return render_template("login.html")

@app.route("/logout")
@login_required
def logout():
    logout_user()
    flash("Logged out.", "info")
    return redirect(url_for("products"))

# ----- Admin: Create -----
@app.route("/admin/products/new", methods=["GET", "POST"])
@admin_required
def product_create():
    if request.method == "POST":
        name = request.form["name"].strip()
        price = float(request.form["price"])
        desc = request.form.get("description", "").strip()
        prod = Product(name=name, price=price, description=desc)
        db.session.add(prod)
        db.session.commit()
        flash("Product created.", "success")
        return redirect(url_for("products"))
    return render_template("product_form.html", action="Create", product=None)

# ----- Admin: Edit -----
@app.route("/admin/products/<int:pid>/edit", methods=["GET", "POST"])
@admin_required
def product_edit(pid):
    prod = Product.query.get_or_404(pid)
    if request.method == "POST":
        prod.name = request.form["name"].strip()
        prod.price = float(request.form["price"])
        prod.description = request.form.get("description", "").strip()
        db.session.commit()
        flash("Product updated.", "success")
        return redirect(url_for("products"))
    return render_template("product_form.html", action="Edit", product=prod)

# ----- Admin: Delete -----
@app.route("/admin/products/<int:pid>/delete", methods=["POST"])
@admin_required
def product_delete(pid):
    prod = Product.query.get_or_404(pid)
    db.session.delete(prod)
    db.session.commit()
    flash("Product deleted.", "warning")
    return redirect(url_for("products"))

if __name__ == "__main__":
    app.run(debug=True)
