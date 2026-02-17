from flask import Flask, render_template, request, redirect, session, flash
from flask_sqlalchemy import SQLAlchemy
from functools import wraps
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.config['SECRET_KEY'] = 'secret'
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///data.db'

db = SQLAlchemy(app)

class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(100))
    email = db.Column(db.String(100), unique=True)
    password = db.Column(db.String(200))
    role = db.Column(db.String(20)) 

class Task(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    title = db.Column(db.String(200))
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'))
    status = db.Column(db.String(20), default="Pending")


def login_required(func):
    @wraps(func)
    def decorated(*args, **kwargs):
        if 'user_id' not in session:
            flash("Please login first.", "warning")
            return redirect('/login')
        return func(*args, **kwargs)
    return decorated

def admin_required(func):
    @wraps(func)
    @login_required
    def decorated(*args, **kwargs):
        if session.get('role') != "admin":
            flash("Admin access only!", "danger")
            return redirect('/')
        return func(*args, **kwargs)
    return decorated

def user_required(func):
    @wraps(func)
    @login_required
    def decorated(*args, **kwargs):
        if session.get('role') != "user":
            flash("User access only!", "danger")
            return redirect('/')
        return func(*args, **kwargs)
    return decorated

@app.route('/')
def index():
    return redirect('/login')

@app.route('/login', methods=['GET','POST'])
def login():
    if request.method == 'POST':
        user = User.query.filter_by(email=request.form['email']).first()
        if user and check_password_hash(user.password, request.form['password']):
            session['user_id'] = user.id
            session['role'] = user.role
            flash(f"Welcome, {user.name}!", "success")
            return redirect('/admin' if user.role=="admin" else '/user')
        flash("Invalid email or password", "danger")
    return render_template('login.html')

@app.route('/logout')
@login_required
def logout():
    session.clear()
    flash("Logged out successfully.", "info")
    return redirect('/login')

@app.route('/admin')
@admin_required
def admin_dashboard():
    users = User.query.filter_by(role="user").all()
    return render_template('admin_home.html', users=users)

@app.route('/add', methods=['POST'])
@admin_required
def add_user():
    email = request.form['email']
    if User.query.filter_by(email=email).first():
        flash("Email already exists!", "warning")
    else:
        new_user = User(
            name=request.form['name'],
            email=email,
            password=generate_password_hash(request.form['password']),
            role="user"
        )
        db.session.add(new_user)
        db.session.commit()
        flash("User added successfully!", "success")
    return redirect('/admin')

@app.route('/delete/<int:id>', methods=['POST'])
@admin_required
def delete_user(id):
    user = User.query.get(id)
    if user:
        db.session.delete(user)
        db.session.commit()
        flash("User deleted successfully!", "success")
    else:
        flash("User not found!", "warning")
    return redirect('/admin')

@app.route('/assign/<int:user_id>', methods=['POST'])
@admin_required
def assign_task(user_id):
    user = User.query.get(user_id)
    if user:
        task = Task(title=request.form['title'], user_id=user.id)
        db.session.add(task)
        db.session.commit()
        print("Task assigned successfully!", "success")
    else:
        print("User not found!", "warning")
    return redirect('/admin')


@app.route('/user')
@user_required
def user_dashboard():
    tasks = Task.query.filter_by(user_id=session['user_id']).all()
    return render_template('user_home.html', tasks=tasks)


@app.route('/complete/<int:task_id>', methods=['POST'])
@user_required
def complete_task(task_id):
    task = Task.query.get(task_id)
    if task and task.user_id == session['user_id']:
        task.status = "Completed"
        db.session.commit()
        flash("Task marked as completed!", "success")
    else:
        flash("Task not found or unauthorized!", "warning")
    return redirect('/user')

with app.app_context():
    db.create_all()
    admin = User.query.filter_by(email="admin@gmail.com").first()
    if not admin:
        admin = User(
            name="Admin",
            email="admin@gmail.com",
            password=generate_password_hash("admin123"),
            role="admin"
        )
        db.session.add(admin)
        db.session.commit()
    else:
        try:
            if len(admin.password) < 20:
                admin.password = generate_password_hash("admin123")
                db.session.commit()
                print("Admin password updated to hashed value.")
        except:
            pass

if __name__ == "__main__":
    app.run(debug=True)
