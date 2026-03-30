from flask import Flask, render_template, request, redirect, url_for, session, flash, jsonify
from flask_sqlalchemy import SQLAlchemy
from sqlalchemy import UniqueConstraint
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from functools import wraps
from datetime import datetime
import os

# ── setup ─────────────────────────────────────────────────────────────────────
app = Flask(__name__)
app.secret_key = 'secret123'
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///placement.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
app.config['UPLOAD_FOLDER'] = 'static/uploads'
os.makedirs('static/uploads', exist_ok=True)

db = SQLAlchemy(app)

# ── models ────────────────────────────────────────────────────────────────────
class User(db.Model):
    id       = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    password = db.Column(db.String(256), nullable=False)
    role     = db.Column(db.String(20), nullable=False)   # admin | company | student
    email    = db.Column(db.String(120))
    student  = db.relationship('Student', backref='user', uselist=False, cascade='all, delete-orphan')
    company  = db.relationship('Company', backref='user', uselist=False, cascade='all, delete-orphan')


class Student(db.Model):
    id             = db.Column(db.Integer, primary_key=True)
    user_id        = db.Column(db.Integer, db.ForeignKey('user.id'), unique=True, nullable=False)
    full_name      = db.Column(db.String(120), nullable=False)
    roll_number    = db.Column(db.String(40))
    department     = db.Column(db.String(80))
    year           = db.Column(db.Integer)
    cgpa           = db.Column(db.Float)
    phone          = db.Column(db.String(20))
    resume_path    = db.Column(db.String(256))
    is_blacklisted = db.Column(db.Boolean, default=False)
    applications   = db.relationship('Application', backref='student', cascade='all, delete-orphan')


class Company(db.Model):
    id              = db.Column(db.Integer, primary_key=True)
    user_id         = db.Column(db.Integer, db.ForeignKey('user.id'), unique=True, nullable=False)
    company_name    = db.Column(db.String(120), nullable=False)
    hr_contact      = db.Column(db.String(120))
    website         = db.Column(db.String(200))
    description     = db.Column(db.Text)
    industry        = db.Column(db.String(80))
    approval_status = db.Column(db.String(20), default='pending')  # pending | approved | rejected
    is_blacklisted  = db.Column(db.Boolean, default=False)
    drives          = db.relationship('Drive', backref='company', cascade='all, delete-orphan')


class Drive(db.Model):
    id           = db.Column(db.Integer, primary_key=True)
    company_id   = db.Column(db.Integer, db.ForeignKey('company.id'), nullable=False)
    title        = db.Column(db.String(120), nullable=False)
    description  = db.Column(db.Text)
    eligibility  = db.Column(db.Text)
    salary       = db.Column(db.String(80))
    location     = db.Column(db.String(120))
    deadline     = db.Column(db.String(20))
    status       = db.Column(db.String(20), default='pending')  # pending | approved | rejected | closed
    created_at   = db.Column(db.DateTime, default=datetime.utcnow)
    applications = db.relationship('Application', backref='drive', cascade='all, delete-orphan')


class Application(db.Model):
    id         = db.Column(db.Integer, primary_key=True)
    student_id = db.Column(db.Integer, db.ForeignKey('student.id'), nullable=False)
    drive_id   = db.Column(db.Integer, db.ForeignKey('drive.id'), nullable=False)
    applied_at = db.Column(db.DateTime, default=datetime.utcnow)
    status     = db.Column(db.String(20), default='Applied')  # Applied | Shortlisted | Selected | Rejected
    remarks    = db.Column(db.String(200))
    __table_args__ = (UniqueConstraint('student_id', 'drive_id'),)


# ── init db ───────────────────────────────────────────────────────────────────
def init_db():
    with app.app_context():
        db.create_all()
        if not User.query.filter_by(role='admin').first():
            db.session.add(User(
                username=  'admin',
                password = generate_password_hash('admin123'),
                role     = 'admin',
                email    = 'admin@college.edu'
            ))
            db.session.commit()

# ── auth decorators ───────────────────────────────────────────────────────────
def login_required(f):
    @wraps(f)
    def wrap(*a, **kw):
        if 'user_id' not in session:
            return redirect(url_for('login'))
        return f(*a, **kw)
    return wrap

def role_required(*roles):
    def dec(f):
        @wraps(f)
        def wrap(*a, **kw):
            if session.get('role') not in roles:
                return redirect(url_for('login'))
            return f(*a, **kw)
        return wrap
    return dec

# ── helpers ───────────────────────────────────────────────────────────────────
def current_student():
    return Student.query.filter_by(user_id=session['user_id']).first_or_404()

def current_company():
    return Company.query.filter_by(user_id=session['user_id']).first_or_404()

# ══════════════════════════════════════════════════════════════════════════════
#  AUTH
# ══════════════════════════════════════════════════════════════════════════════
@app.route('/')
def index():
    return redirect(url_for('dashboard') if 'user_id' in session else url_for('login'))

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        user = User.query.filter_by(username=request.form['username']).first()
        if not user or not check_password_hash(user.password, request.form['password']):
            flash('Invalid credentials.', 'danger')
            return render_template('login.html')
        if user.role == 'company':
            if user.company.approval_status != 'approved':
                flash('Awaiting admin approval.', 'warning')
                return render_template('login.html')
            if user.company.is_blacklisted:
                flash('Your company is blacklisted.', 'danger')
                return render_template('login.html')
        session.update(user_id=user.id, username=user.username, role=user.role)
        return redirect(url_for('dashboard'))
    return render_template('login.html')

@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        role = request.form['role']
        if User.query.filter_by(username=request.form['username']).first():
            flash('Username taken.', 'danger')
            return render_template('register.html')
        u = User(username=request.form['username'],
                 password=generate_password_hash(request.form['password']),
                 role=role, email=request.form.get('email',''))
        db.session.add(u)
        db.session.flush()
        if role == 'student':
            db.session.add(Student(user_id=u.id,
                full_name=request.form.get('full_name', u.username),
                roll_number=request.form.get('roll_number',''),
                department=request.form.get('department',''),
                year=request.form.get('year', 1),
                cgpa=request.form.get('cgpa') or None,
                phone=request.form.get('phone','')))
        else:
            db.session.add(Company(user_id=u.id,
                company_name=request.form.get('company_name',''),
                hr_contact=request.form.get('hr_contact',''),
                website=request.form.get('website',''),
                description=request.form.get('description',''),
                industry=request.form.get('industry','')))
        db.session.commit()
        flash('Registered! ' + ('Await admin approval.' if role=='company' else 'You can login now.'), 'success')
        return redirect(url_for('login'))
    return render_template('register.html')

@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('login'))

@app.route('/dashboard')
@login_required
def dashboard():
    return redirect(url_for(session['role'] + '_dashboard'))

# ══════════════════════════════════════════════════════════════════════════════
#  ADMIN
# ══════════════════════════════════════════════════════════════════════════════
@app.route('/admin')
@login_required 
@role_required('admin')
def admin_dashboard():
    return render_template('admin/dashboard.html',
        students=Student.query.count(), companies=Company.query.count(),
        drives=Drive.query.count(),     applications=Application.query.count(),
        pending_cos=Company.query.filter_by(approval_status='pending').all(),
        pending_drives=Drive.query.filter_by(status='pending').all())

@app.route('/admin/companies')
@login_required 
@role_required('admin')
def admin_companies():
    q = request.args.get('q','')
    cos = Company.query.filter(Company.company_name.ilike(f'%{q}%')).all() if q else Company.query.all()
    return render_template('admin/companies.html', companies=cos, q=q)

@app.route('/admin/company/<int:id>/<action>')
@login_required 
@role_required('admin')
def company_action(id, action):
    c = Company.query.get_or_404(id)
    if action == 'approve':   c.approval_status = 'approved'
    elif action == 'reject':  c.approval_status = 'rejected'
    elif action == 'blacklist':
        c.is_blacklisted = not c.is_blacklisted
        if c.is_blacklisted:
            for d in c.drives: d.status = 'closed'
    elif action == 'delete':
        db.session.delete(c.user)
    db.session.commit()
    flash(f'Company {action}d.', 'success')
    return redirect(url_for('admin_companies'))

@app.route('/admin/students')
@login_required 
@role_required('admin')
def admin_students():
    q = request.args.get('q','')
    students = Student.query.filter(
        Student.full_name.ilike(f'%{q}%') | Student.roll_number.ilike(f'%{q}%')
    ).all() if q else Student.query.all()
    return render_template('admin/students.html', students=students, q=q)

@app.route('/admin/student/<int:id>/<action>')
@login_required 
@role_required('admin')
def student_action(id, action):
    s = Student.query.get_or_404(id)
    if action == 'blacklist': s.is_blacklisted = not s.is_blacklisted
    elif action == 'delete':  db.session.delete(s.user)
    db.session.commit()
    flash(f'Student {action}d.', 'success')
    return redirect(url_for('admin_students'))

@app.route('/admin/drives')
@login_required 
@role_required('admin')
def admin_drives():
    return render_template('admin/drives.html', drives=Drive.query.order_by(Drive.created_at.desc()).all())

@app.route('/admin/drive/<int:id>/<action>')
@login_required 
@role_required('admin')
def drive_action(id, action):
    d = Drive.query.get_or_404(id)
    if action == 'approve': d.status = 'approved'
    elif action == 'reject': d.status = 'rejected'
    db.session.commit()
    flash(f'Drive {action}d.', 'success')
    return redirect(url_for('admin_drives'))

@app.route('/admin/applications')
@login_required 
@role_required('admin')
def admin_applications():
    return render_template('admin/applications.html',
        applications=Application.query.order_by(Application.applied_at.desc()).all())

# ══════════════════════════════════════════════════════════════════════════════
#  COMPANY
# ══════════════════════════════════════════════════════════════════════════════
@app.route('/company_dashboard')
@login_required 
@role_required('company')
def company_dashboard():
    return render_template('company/dashboard.html', company=current_company())

@app.route('/company/drive/new', methods=['GET','POST'])
@login_required 
@role_required('company')
def new_drive():
    c = current_company()
    if c.approval_status != 'approved':
        flash('Need admin approval first.', 'warning')
        return redirect(url_for('company_dashboard'))
    if request.method == 'POST':
        db.session.add(Drive(company_id=c.id,
            title=request.form['title'], description=request.form.get('description',''),
            eligibility=request.form.get('eligibility',''), salary=request.form.get('salary',''),
            location=request.form.get('location',''), deadline=request.form.get('deadline','')))
        db.session.commit()
        flash('Drive submitted for approval.', 'success')
        return redirect(url_for('company_dashboard'))
    return render_template('company/drive_form.html', drive=None)

@app.route('/company/drive/<int:id>/edit', methods=['GET','POST'])
@login_required 
@role_required('company')
def edit_drive(id):
    d = Drive.query.filter_by(id=id, company_id=current_company().id).first_or_404()
    if request.method == 'POST':
        d.title=request.form['title']; d.description=request.form.get('description','')
        d.eligibility=request.form.get('eligibility',''); d.salary=request.form.get('salary','')
        d.location=request.form.get('location',''); d.deadline=request.form.get('deadline','')
        db.session.commit()
        flash('Drive updated.', 'success')
        return redirect(url_for('company_dashboard'))
    return render_template('company/drive_form.html', drive=d)

@app.route('/company/drive/<int:id>/<action>')
@login_required 
@role_required('company')
def company_drive_action(id, action):
    d = Drive.query.filter_by(id=id, company_id=current_company().id).first_or_404()
    if action == 'close':  d.status = 'closed'
    elif action == 'delete': db.session.delete(d)
    db.session.commit()
    return redirect(url_for('company_dashboard'))

@app.route('/company/drive/<int:id>/applications')
@login_required 
@role_required('company')
def drive_applications(id):
    d = Drive.query.filter_by(id=id, company_id=current_company().id).first_or_404()
    return render_template('company/applications.html', drive=d)

@app.route('/company/application/<int:id>/update', methods=['POST'])
@login_required 
@role_required('company')
def update_application(id):
    a = Application.query.get_or_404(id)
    a.status = request.form['status']
    a.remarks = request.form.get('remarks','')
    db.session.commit()
    flash('Updated.', 'success')
    return redirect(url_for('drive_applications', id=a.drive_id))

@app.route('/company/profile', methods=['GET','POST'])
@login_required 
@role_required('company')
def company_profile():
    c = current_company()
    if request.method == 'POST':
        c.hr_contact=request.form['hr_contact']; c.website=request.form['website']
        c.description=request.form['description']; c.industry=request.form['industry']
        db.session.commit()
        flash('Profile updated.', 'success')
        return redirect(url_for('company_profile'))
    return render_template('company/profile.html', company=c)

# ══════════════════════════════════════════════════════════════════════════════
#  STUDENT
# ══════════════════════════════════════════════════════════════════════════════
@app.route('/student_dashboard')
@login_required 
@role_required('student')
def student_dashboard():
    s = current_student()
    applied_ids = [a.drive_id for a in s.applications]
    q = Drive.query.filter_by(status='approved')
    if applied_ids:
        q = q.filter(Drive.id.notin_(applied_ids))
    return render_template('student/dashboard.html', student=s,
        open_drives=q.order_by(Drive.created_at.desc()).all())

@app.route('/student/drive/<int:id>')
@login_required 
@role_required('student')
def view_drive(id):
    s = current_student()
    d = Drive.query.filter_by(id=id, status='approved').first_or_404()
    already = Application.query.filter_by(student_id=s.id, drive_id=id).first()
    return render_template('student/view_drive.html', drive=d, already_applied=already)

@app.route('/student/drive/<int:id>/apply', methods=['POST'])
@login_required 
@role_required('student')
def apply(id):
    s = current_student()
    if s.is_blacklisted:
        flash('You are blacklisted.', 'danger')
    elif Application.query.filter_by(student_id=s.id, drive_id=id).first():
        flash('Already applied.', 'warning')
    else:
        db.session.add(Application(student_id=s.id, drive_id=id))
        db.session.commit()
        flash('Applied!', 'success')
    return redirect(url_for('student_dashboard'))

@app.route('/student/history')
@login_required 
@role_required('student')
def student_history():
    s = current_student()
    return render_template('student/history.html', student=s,
        history=Application.query.filter_by(student_id=s.id).order_by(Application.applied_at.desc()).all())

@app.route('/student/profile', methods=['GET','POST'])
@login_required 
@role_required('student')
def student_profile():
    s = current_student()
    if request.method == 'POST':
        s.full_name=request.form['full_name']; s.department=request.form['department']
        s.year=request.form['year']; s.cgpa=request.form['cgpa'] or None
        s.phone=request.form['phone']
        f = request.files.get('resume')
        if f and f.filename and f.filename.rsplit('.',1)[-1].lower() in {'pdf','doc','docx'}:
            fname = secure_filename(f'resume_{s.id}_{f.filename}')
            f.save(os.path.join(app.config['UPLOAD_FOLDER'], fname))
            s.resume_path = fname
        db.session.commit()
        flash('Profile updated.', 'success')
        return redirect(url_for('student_profile'))
    return render_template('student/profile.html', student=s)

# ══════════════════════════════════════════════════════════════════════════════
#  API
# ══════════════════════════════════════════════════════════════════════════════
@app.route('/api/drives')
def api_drives():
    return jsonify([{'id':d.id,'title':d.title,'company':d.company.company_name,
        'location':d.location,'salary':d.salary,'deadline':d.deadline}
        for d in Drive.query.filter_by(status='approved').all()])

@app.route('/api/applications/<int:drive_id>')
@login_required 
@role_required('admin','company')
def api_applications(drive_id):
    return jsonify([{'id':a.id,'student':a.student.full_name,
        'roll':a.student.roll_number,'status':a.status}
        for a in Application.query.filter_by(drive_id=drive_id).all()])

# ══════════════════════════════════════════════════════════════════════════════
if __name__ == '__main__':
    init_db()
    app.run(debug=True)
