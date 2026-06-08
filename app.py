from flask import Flask, render_template, request, redirect, session
from sqlalchemy import create_engine, Column, Integer, String
from sqlalchemy.orm import declarative_base, sessionmaker
import subprocess, time, os, datetime




app = Flask(__name__)
app.secret_key = "mcmp2024_secret_key_change_in_production"


DATABASE_URL = "mysql+pymysql://root:Thanu%4007@127.0.0.1:3306/mcmp"
engine = create_engine(DATABASE_URL, echo=False)
DBSession = sessionmaker(bind=engine)


Base = declarative_base()


BASE_DIR    = r"C:\Users\Thanushree\OneDrive\Desktop\MCMP"
DOSBOX_PATH = r"C:\Program Files (x86)\DOSBox-0.74-3\DOSBox.exe"


MAX_ATTEMPTS = 3




# ── Employee model ────────────────────────────────────────────


class Employee(Base):
    __tablename__ = "employees"
    id         = Column(Integer, primary_key=True, autoincrement=True)
    name       = Column(String(100), nullable=False)
    department = Column(String(100), nullable=False)
    salary     = Column(Integer, nullable=False)
    password   = Column(String(50), nullable=False, server_default="emp123")


    def to_dict(self):
        return {
            "id":         self.id,
            "name":       self.name,
            "department": self.department,
            "salary":     self.salary,
        }




# ── DB helpers ────────────────────────────────────────────────


def load_employees():
    db = DBSession()
    try:
        return [e.to_dict() for e in db.query(Employee).all()]
    finally:
        db.close()




def get_employee(emp_id):
    db = DBSession()
    try:
        emp = db.get(Employee, emp_id)
        return emp.to_dict() if emp else None
    finally:
        db.close()




# ── Write USERS.TXT from DB for assembly ─────────────────────


def write_users_txt():
    db = DBSession()
    try:
        employees  = db.query(Employee).all()
        users_path = os.path.join(BASE_DIR, "USERS.TXT")
        with open(users_path, "w", newline="") as f:
            for emp in employees:
                name = emp.name.strip().upper()
                pw   = (emp.password or "emp123").strip()
                f.write(f"{name}|{pw}\r\n")
    finally:
        db.close()




# ── Assembly file readers ─────────────────────────────────────


def read_attempts():
    p = os.path.join(BASE_DIR, "attempts.txt")
    if not os.path.exists(p):
        return 0
    try:
        with open(p, "r") as f:
            return int(f.read().strip())
    except Exception:
        return 0




# ── Python writes audit log after successful salary update ────
# Format: SALARY_UPDATED|EMP_NAME|OLD_SALARY|NEW_SALARY|TIMESTAMP


def write_audit_log(emp_name, old_salary, new_salary):
    p         = os.path.join(BASE_DIR, "audit.log")
    timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with open(p, "a", newline="") as f:
        f.write(f"SALARY_UPDATED|{emp_name.strip().upper()}|{old_salary}|{new_salary}|{timestamp}\r\n")




def read_audit_log():
    p       = os.path.join(BASE_DIR, "audit.log")
    entries = []
    if not os.path.exists(p):
        return entries
    try:
        with open(p, "r") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                parts = line.split("|")
                if len(parts) >= 4:
                    entries.append({
                        "emp":  parts[1],
                        "old":  int(parts[2]) if parts[2].isdigit() else 0,
                        "new":  int(parts[3]) if parts[3].isdigit() else 0,
                        "time": parts[4] if len(parts) > 4 else "Recent",
                    })
    except Exception as e:
        print(f"[AUDIT LOG ERROR] {e}")
    return entries




# ── Assembly engine ───────────────────────────────────────────


def run_assembly(action, role="", password="", name="",
                 emp_id="", old_salary="", new_salary=""):


    write_users_txt()


    input_path  = os.path.join(BASE_DIR, "INPUT.TXT")
    result_path = os.path.join(BASE_DIR, "RESULT.TXT")


    if os.path.exists(result_path):
        os.remove(result_path)


    with open(input_path, "w", newline="") as f:
        f.write(action.strip().upper()  + "\r\n")
        f.write(role.strip().upper()    + "\r\n")
        f.write(password.strip()        + "\r\n")
        f.write(name.strip().upper()    + "\r\n")
        f.write(str(emp_id).strip()     + "\r\n")
        f.write(str(old_salary).strip() + "\r\n")
        f.write(str(new_salary).strip() + "\r\n")


    conf_path = os.path.join(BASE_DIR, "dosbox_run.conf")
    with open(conf_path, "w") as f:
        f.write(f"""[sdl]
fullscreen=false
autolock=false


[dosbox]
memsize=16


[cpu]
core=normal
cputype=auto
cycles=max


[autoexec]
mount c "{BASE_DIR}"
c:
login.exe
exit
""")


    proc = subprocess.Popen([DOSBOX_PATH, "-conf", conf_path, "-noconsole"])


    start = time.time()
    while time.time() - start < 20:
        if os.path.exists(result_path):
            time.sleep(0.4)
            break
        time.sleep(0.2)


    try:
        proc.terminate()
    except Exception:
        pass


    if os.path.exists(result_path):
        with open(result_path, "r") as f:
            result = f.read().strip()
        print(f"[ASM RESULT] {result!r}")
        valid = {"OK_HR", "OK_EMPLOYEE", "FAIL", "LOCKED", "SAL_OK", "SAL_FAIL"}
        return result if result in valid else "ERROR"


    print("[ASM RESULT] RESULT.TXT not found — DOSBox timed out")
    return "ERROR"




# ── Routes ────────────────────────────────────────────────────


@app.route("/")
def home():
    return render_template("login.html", message="", lock_time=0)




@app.route("/login", methods=["POST"])
def login():
    name     = request.form.get("name", "").strip()
    role     = request.form.get("role", "").strip().upper()
    password = request.form.get("password", "").strip()


    result = run_assembly("LOGIN", role=role, password=password, name=name)


    if result == "OK_HR":
        session["name"] = name
        session["role"] = "HR"
        return redirect("/hr_dashboard")


    if result == "OK_EMPLOYEE":
        session["name"] = name
        session["role"] = "EMPLOYEE"
        return redirect("/employee_dashboard")


    if result == "LOCKED":
        return render_template("login.html",
                               message="Account locked — too many failed attempts.",
                               lock_time=180)


    if result == "FAIL":
        attempts  = read_attempts()
        remaining = max(0, MAX_ATTEMPTS - attempts)
        return render_template("login.html",
                               message=f"Wrong credentials. {remaining} attempt(s) left.",
                               lock_time=0)


    return render_template("login.html",
                           message="System error. Please try again.",
                           lock_time=0)




@app.route("/hr_dashboard")
def hr_dashboard():
    if "name" not in session or session.get("role") != "HR":
        return redirect("/")
    employees = load_employees()
    total     = sum(e["salary"] for e in employees)
    audit_log = read_audit_log()
    return render_template("hr_dashboard.html",
                           name=session["name"],
                           employees=employees,
                           total=total,
                           audit_log=audit_log)




@app.route("/employee_dashboard")
def employee_dashboard():
    if "name" not in session or session.get("role") != "EMPLOYEE":
        return redirect("/")
    name      = session["name"]
    employees = load_employees()
    emp_data  = next((e for e in employees
                      if e["name"].lower() == name.lower()), None)
    if not emp_data:
        emp_data = {"name": name, "department": "General", "salary": 50000}
    return render_template("employee_dashboard.html", name=name, emp_data=emp_data)




@app.route("/performance")
def performance():
    if "name" not in session:
        return redirect("/")
    return render_template("performance.html", name=session["name"])




@app.route("/view_employees")
def view_employees():
    if "name" not in session or session.get("role") != "HR":
        return redirect("/")
    employees = load_employees()
    return render_template("view_employees.html", employees=employees)




@app.route("/add_employee", methods=["GET", "POST"])
def add_employee():
    if "name" not in session or session.get("role") != "HR":
        return redirect("/")


    if request.method == "POST":
        name       = request.form.get("name", "").strip()
        department = request.form.get("department", "").strip()
        salary     = request.form.get("salary", "").strip()
        password   = request.form.get("password", "").strip() or "emp123"


        if name and department and salary.isdigit():
            db = DBSession()
            try:
                db.add(Employee(name=name, department=department,
                                salary=int(salary), password=password))
                db.commit()
            finally:
                db.close()
            return redirect("/view_employees")


        return render_template("add_employee.html",
                               message="Please fill all fields correctly.")


    return render_template("add_employee.html", message="")




@app.route("/edit_salary/<int:emp_id>")
def edit_salary(emp_id):
    if "name" not in session or session.get("role") != "HR":
        return redirect("/")
    employee = get_employee(emp_id)
    if not employee:
        return redirect("/view_employees")
    return render_template("edit_salary.html", employee=employee)




@app.route("/update_salary", methods=["POST"])
def update_salary():
    if "name" not in session or session.get("role") != "HR":
        return redirect("/")


    emp_id     = request.form.get("id", "").strip()
    new_salary = request.form.get("salary", "").strip()


    if not emp_id.isdigit() or not new_salary.isdigit():
        return render_template("error.html", message="Invalid input.")


    employee = get_employee(int(emp_id))
    if not employee:
        return render_template("error.html", message="Employee not found.")


    old_salary = str(employee["salary"])
    cap = int(old_salary) * 120 // 100
    if int(new_salary) > cap:
        return render_template("error.html",
                               message=f"Salary increment exceeds 20% cap. Max allowed: ₹{cap:,}")


    result = run_assembly("UPDATE", emp_id=emp_id,
                          old_salary=old_salary, new_salary=new_salary)


    if result == "SAL_OK":
        db = DBSession()
        try:
            emp_obj = db.get(Employee, int(emp_id))
            if emp_obj:
                emp_obj.salary = int(new_salary)
                db.commit()
                # ✅ Python writes audit log — assembly handles the logic,
                #    Python records the result after confirmed DB update
                write_audit_log(emp_obj.name, old_salary, new_salary)
        finally:
            db.close()
        return redirect("/view_employees")


    if result == "SAL_FAIL":
        cap = int(old_salary) * 120 // 100
        return render_template("error.html",
                               message=f"Salary increment exceeds 20% cap. Max allowed: ₹{cap:,}")


    return render_template("error.html", message="Salary update failed.")




@app.route("/logout")
def logout():
    session.clear()
    return redirect("/")




# ── Startup ───────────────────────────────────────────────────


if __name__ == "__main__":
    Base.metadata.create_all(engine)
    db = DBSession()
    try:
        if db.query(Employee).count() == 0:
            db.add_all([
                Employee(name="Aarav Sharma",  department="Engineering", salary=50000, password="emp123"),
                Employee(name="Priya Patel",   department="Marketing",   salary=45000, password="emp123"),
                Employee(name="Rohan Gupta",   department="Finance",     salary=55000, password="emp123"),
                Employee(name="Sneha Reddy",   department="HR",          salary=48000, password="emp123"),
                Employee(name="Vikram Singh",  department="Engineering", salary=52000, password="emp123"),
            ])
            db.commit()
        else:
            for emp in db.query(Employee).all():
                if not emp.password:
                    emp.password = "emp123"
            db.commit()
    finally:
        db.close()


    app.run(debug=True)