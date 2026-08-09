import os, re, sqlite3, hashlib, json
from datetime import datetime, date
from pathlib import Path
from flask import Flask, render_template, request, redirect, url_for, session, flash, send_from_directory, jsonify
from werkzeug.utils import secure_filename
from werkzeug.security import generate_password_hash, check_password_hash
import secrets

BASE = Path(__file__).resolve().parent
UPLOAD_DIR = BASE / "uploads"
DATA_DIR = BASE / "data"
DB = DATA_DIR / "docmind.db"
UPLOAD_DIR.mkdir(exist_ok=True)
DATA_DIR.mkdir(exist_ok=True)

app = Flask(__name__)
app.secret_key = os.environ.get("DOCVERSE_SECRET", "change-this-secret-in-production")
app.config["MAX_CONTENT_LENGTH"] = 25 * 1024 * 1024

ALLOWED = {"pdf","png","jpg","jpeg","docx","txt"}
CATEGORIES = {
    "Education": ["marksheet","mark sheet","certificate","diploma","degree","college","university","semester","exam","transcript","education","school","admission"],
    "Identity": ["aadhaar","aadhar","pan card","passport","voter","identity","id card","driving licence","driving license","birth certificate"],
    "Finance": ["bank","account","statement","loan","tax","itr","salary","invoice","payment","transaction","finance"],
    "Bills & Receipts": ["receipt","bill","electricity","water bill","gas bill","purchase","order","invoice","fees"],
    "Career": ["resume","cv","curriculum vitae","experience","offer letter","internship","job","employment","appointment"],
    "Legal": ["agreement","contract","legal","affidavit","court","lease","rent","terms","policy"],
    "Medical": ["medical","hospital","doctor","prescription","medicine","laboratory","lab report","health"],
    "Personal": ["personal","letter","photo","application"],
}
SENSITIVE = {
    "Government ID": [r"\b\d{4}\s?\d{4}\s?\d{4}\b", r"\b[A-Z]{5}\d{4}[A-Z]\b"],
    "Bank/Financial": [r"\b\d{9,18}\b", r"\bifsc\b", r"\baccount number\b"],
    "Contact": [r"\b[6-9]\d{9}\b", r"[\w.+-]+@[\w-]+\.[\w.-]+"],
    "Address": [r"\baddress\b", r"\bpin\s*code\b", r"\bpincode\b"],
}

def db():
    con = sqlite3.connect(DB)
    con.row_factory = sqlite3.Row
    return con

def init_db():
    con = db()
    con.executescript("""
    CREATE TABLE IF NOT EXISTS users(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        password TEXT NOT NULL,
        reset_token TEXT,
        created_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS documents(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL,
        original_name TEXT NOT NULL,
        stored_name TEXT NOT NULL,
        category TEXT NOT NULL,
        importance TEXT NOT NULL,
        extracted_text TEXT DEFAULT '',
        size INTEGER DEFAULT 0,
        file_hash TEXT NOT NULL,
        expiry_date TEXT,
        sensitive TEXT DEFAULT '',
        created_at TEXT NOT NULL,
        deleted_at TEXT,
        FOREIGN KEY(user_id) REFERENCES users(id)
    );
    CREATE TABLE IF NOT EXISTS activity_log(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL,
        action TEXT NOT NULL,
        document_id INTEGER,
        document_name TEXT,
        details TEXT DEFAULT '',
        created_at TEXT NOT NULL,
        FOREIGN KEY(user_id) REFERENCES users(id)
    );
    """)
    try:
        con.execute("ALTER TABLE users ADD COLUMN reset_token TEXT")
        con.commit()
    except sqlite3.OperationalError:
        pass
    try:
        con.execute("ALTER TABLE documents ADD COLUMN deleted_at TEXT")
        con.commit()
    except sqlite3.OperationalError:
        pass
    con.close()

def image_ocr_text(path):
    try:
        import pytesseract
        from PIL import Image
        return pytesseract.image_to_string(Image.open(path))[:100000]
    except Exception:
        return ""

def extract_text(path):
    ext = path.suffix.lower()
    if ext == ".txt":
        try: return path.read_text(errors="ignore")[:100000]
        except Exception: return ""
    if ext == ".pdf":
        try:
            from pypdf import PdfReader
            reader = PdfReader(str(path))
            return "\n".join((page.extract_text() or "") for page in reader.pages)[:100000]
        except Exception:
            return ""
    if ext == ".docx":
        try:
            from docx import Document
            doc = Document(path)
            return "\n".join(p.text for p in doc.paragraphs)[:100000]
        except Exception:
            return ""
    if ext in {".png", ".jpg", ".jpeg"}:
        return image_ocr_text(path)
    return ""

def classify(text, filename):
    blob = (filename + " " + text).lower()
    scores = {c: sum(blob.count(k) for k in keys) for c, keys in CATEGORIES.items()}
    best = max(scores, key=scores.get)
    return best if scores[best] > 0 else "Unclassified"

def importance(category, text):
    if category in {"Identity","Legal","Medical"}: return "Critical"
    if category in {"Education","Finance","Career"}: return "Important"
    return "Normal"

def detect_expiry(text):
    patterns = [
        r"(?:expiry|expires|valid until|valid upto|valid up to|expiration)\D{0,20}(\d{1,2}[/-]\d{1,2}[/-]\d{2,4})",
        r"(?:expiry|expires|valid until|valid upto|valid up to|expiration)\D{0,20}(\d{1,2}\s+[A-Za-z]{3,9}\s+\d{4})"
    ]
    for p in patterns:
        m = re.search(p, text, re.I)
        if m:
            raw = m.group(1)
            for fmt in ("%d/%m/%Y","%d-%m-%Y","%d/%m/%y","%d-%m-%y","%d %B %Y","%d %b %Y"):
                try: return datetime.strptime(raw, fmt).date().isoformat()
                except ValueError: pass
    return ""

def sensitive_hits(text):
    hits = []
    for label, patterns in SENSITIVE.items():
        if any(re.search(p, text, re.I) for p in patterns):
            hits.append(label)
    return ", ".join(hits)

def nice_filename(original, category, text):
    stem = Path(original).stem
    year = re.search(r"\b(20\d{2}|19\d{2})\b", text)
    clean = re.sub(r"[^A-Za-z0-9]+", "_", stem).strip("_")
    prefix = category.replace(" & ", "_").replace(" ", "_")
    return f"{prefix}_{clean or 'Document'}_{year.group(1) if year else datetime.now().year}{Path(original).suffix.lower()}"

def require_login():
    return "user_id" in session

def log_activity(action, document_id=None, document_name=None, details=""):
    """Write a human-readable audit event for the signed-in user."""
    if "user_id" not in session:
        return
    con = db()
    con.execute(
        "INSERT INTO activity_log(user_id,action,document_id,document_name,details,created_at) VALUES(?,?,?,?,?,?)",
        (session["user_id"], action, document_id, document_name or "", details, datetime.now().isoformat(timespec="seconds"))
    )
    con.commit()
    con.close()

@app.route("/")
def index():
    if not require_login(): return redirect(url_for("login"))
    return redirect(url_for("dashboard"))

@app.route("/login", methods=["GET","POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username","").strip()
        password = request.form.get("password","")
        con = db(); user = con.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone(); con.close()
        if user and check_password_hash(user["password"], password):
            session["user_id"] = user["id"]; session["username"] = user["username"]
            log_activity("Signed in", details="Successful login")
            return redirect(url_for("dashboard"))
        flash("Invalid username or password.", "error")
    return render_template("login.html")

@app.route("/register", methods=["GET","POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username","").strip()
        password = request.form.get("password","")
        if len(username) < 3 or len(password) < 6:
            flash("Username needs 3+ characters and password needs 6+ characters.", "error")
        else:
            try:
                con=db(); con.execute("INSERT INTO users(username,password,created_at) VALUES(?,?,?)",
                    (username, generate_password_hash(password), datetime.now().isoformat())); con.commit(); con.close()
                flash("Account created. Please sign in.", "success")
                # Activity starts after the first successful sign-in.
                return redirect(url_for("login"))
            except sqlite3.IntegrityError:
                flash("That username already exists.", "error")
    return render_template("register.html")

@app.route("/logout")
def logout():
    if "user_id" in session:
        log_activity("Signed out", details="User logged out")
    session.clear()
    return redirect(url_for("login"))

@app.route("/forgot-password", methods=["GET","POST"])
def forgot_password():
    if request.method == "POST":
        username=request.form.get("username","").strip()
        con=db(); user=con.execute("SELECT * FROM users WHERE username=?",(username,)).fetchone()
        if user:
            token=secrets.token_urlsafe(24)
            con.execute("UPDATE users SET reset_token=? WHERE id=?",(token,user["id"])); con.commit(); con.close()
            return render_template("forgot.html", generated=True, reset_url=url_for("reset_password", token=token, _external=True))
        con.close(); flash("If that username exists, a reset option is available.","success")
    return render_template("forgot.html", generated=False)

@app.route("/reset-password/<token>", methods=["GET","POST"])
def reset_password(token):
    con=db(); user=con.execute("SELECT * FROM users WHERE reset_token=?",(token,)).fetchone()
    if not user:
        con.close(); return render_template("reset.html", valid=False)
    if request.method=="POST":
        password=request.form.get("password",""); confirm=request.form.get("confirm","")
        if len(password)<6 or password!=confirm:
            con.close(); flash("Passwords must match and contain at least 6 characters.","error"); return render_template("reset.html",valid=True)
        con.execute("UPDATE users SET password=?, reset_token=NULL WHERE id=?",(generate_password_hash(password),user["id"])); con.commit(); con.close()
        flash("Password updated. You can now sign in.","success"); return redirect(url_for("login"))
    con.close(); return render_template("reset.html",valid=True)

@app.route("/scan")
def scan():
    if not require_login(): return redirect(url_for("login"))
    return render_template("scan.html")

@app.route("/dashboard")
def dashboard():
    if not require_login(): return redirect(url_for("login"))
    con=db()
    docs=con.execute("SELECT * FROM documents WHERE user_id=? AND deleted_at IS NULL ORDER BY id DESC", (session["user_id"],)).fetchall()
    con.close()
    total=len(docs); categories={}
    for d in docs: categories[d["category"]] = categories.get(d["category"],0)+1
    expiring=0
    for d in docs:
        if d["expiry_date"]:
            try:
                days=(date.fromisoformat(d["expiry_date"])-date.today()).days
                if 0 <= days <= 30: expiring += 1
            except: pass
    duplicates = max(0, total - len(set(d["file_hash"] for d in docs)))
    return render_template("dashboard.html", docs=docs, total=total, categories=categories,
                           expiring=expiring, duplicates=duplicates)

@app.route("/upload", methods=["POST"])
def upload():
    if not require_login(): return redirect(url_for("login"))
    files=request.files.getlist("files")
    con=db()
    added=0
    uploaded_events=[]
    for f in files:
        if not f or not f.filename: continue
        ext=Path(f.filename).suffix.lower().lstrip(".")
        if ext not in ALLOWED:
            flash(f"Skipped unsupported file: {f.filename}", "error"); continue
        safe=secure_filename(f.filename)
        temp=UPLOAD_DIR / f"tmp_{session['user_id']}_{datetime.now().timestamp()}_{safe}"
        f.save(temp)
        data=temp.read_bytes()
        h=hashlib.sha256(data).hexdigest()
        existing=con.execute("SELECT id FROM documents WHERE user_id=? AND file_hash=? AND deleted_at IS NULL", (session["user_id"],h)).fetchone()
        if existing:
            temp.unlink(missing_ok=True); flash(f"Duplicate skipped: {f.filename}", "error"); continue
        text=request.form.get("ocr_text", "").strip() if ext in {"png","jpg","jpeg"} else ""
        if not text:
            text=extract_text(temp)
        cat=classify(text, f.filename)
        imp=importance(cat,text)
        expiry=detect_expiry(text)
        sens=sensitive_hits(text)
        newname=nice_filename(f.filename,cat,text)
        final=UPLOAD_DIR / f"{session['user_id']}_{datetime.now().strftime('%Y%m%d%H%M%S%f')}_{secure_filename(newname)}"
        temp.rename(final)
        con.execute("""INSERT INTO documents(user_id,original_name,stored_name,category,importance,extracted_text,size,file_hash,expiry_date,sensitive,created_at)
                       VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
                    (session["user_id"],f.filename,final.name,cat,imp,text,len(data),h,expiry,sens,datetime.now().isoformat()))
        added += 1
        uploaded_events.append((f.filename, cat))
    con.commit()
    con.close()
    for filename, cat in uploaded_events:
        log_activity("Uploaded", document_name=filename, details=f"Category: {cat}")
    flash(f"{added} document(s) processed by DocVerse AI.", "success")
    return redirect(url_for("dashboard"))

@app.route("/documents")
def documents():
    if not require_login(): return redirect(url_for("login"))
    q=request.args.get("q","").strip().lower(); cat=request.args.get("category","")
    con=db()
    if q and cat:
        rows=con.execute("SELECT * FROM documents WHERE user_id=? AND category=? AND deleted_at IS NULL AND (lower(original_name) LIKE ? OR lower(extracted_text) LIKE ?) ORDER BY id DESC",
                         (session["user_id"],cat,f"%{q}%",f"%{q}%")).fetchall()
    elif q:
        rows=con.execute("SELECT * FROM documents WHERE user_id=? AND deleted_at IS NULL AND (lower(original_name) LIKE ? OR lower(extracted_text) LIKE ?) ORDER BY id DESC",
                         (session["user_id"],f"%{q}%",f"%{q}%")).fetchall()
    elif cat:
        rows=con.execute("SELECT * FROM documents WHERE user_id=? AND category=? AND deleted_at IS NULL ORDER BY id DESC",(session["user_id"],cat)).fetchall()
    else:
        rows=con.execute("SELECT * FROM documents WHERE user_id=? AND deleted_at IS NULL ORDER BY id DESC",(session["user_id"],)).fetchall()
    con.close()
    return render_template("documents.html", docs=rows, categories=list(CATEGORIES.keys())+["Unclassified"], q=q, cat=cat)

@app.route("/document/<int:doc_id>")
def document(doc_id):
    if not require_login(): return redirect(url_for("login"))
    con=db(); d=con.execute("SELECT * FROM documents WHERE id=? AND user_id=? AND deleted_at IS NULL",(doc_id,session["user_id"])).fetchone(); con.close()
    if not d: return "Not found",404
    return render_template("document.html", d=d)

@app.route("/download/<int:doc_id>")
def download(doc_id):
    if not require_login(): return redirect(url_for("login"))
    con=db(); d=con.execute("SELECT * FROM documents WHERE id=? AND user_id=? AND deleted_at IS NULL",(doc_id,session["user_id"])).fetchone(); con.close()
    if not d: return "Not found",404
    return send_from_directory(UPLOAD_DIR, d["stored_name"], as_attachment=True, download_name=d["original_name"])

@app.route("/preview/<int:doc_id>")
def preview(doc_id):
    if not require_login(): return redirect(url_for("login"))
    con=db(); d=con.execute("SELECT * FROM documents WHERE id=? AND user_id=? AND deleted_at IS NULL",(doc_id,session["user_id"])).fetchone(); con.close()
    if not d: return "Not found",404
    return send_from_directory(UPLOAD_DIR,d["stored_name"],as_attachment=False)

@app.route("/recycle-preview/<int:doc_id>")
def recycle_preview(doc_id):
    if not require_login(): return redirect(url_for("login"))
    con=db()
    d=con.execute(
        "SELECT * FROM documents WHERE id=? AND user_id=? AND deleted_at IS NOT NULL",
        (doc_id,session["user_id"])
    ).fetchone()
    con.close()
    if not d: return "Not found",404
    return send_from_directory(UPLOAD_DIR,d["stored_name"],as_attachment=False)

@app.route("/delete/<int:doc_id>", methods=["POST"])
def delete(doc_id):
    """Move an active document to the recycle bin instead of destroying it."""
    if not require_login(): return redirect(url_for("login"))
    con = db()
    d = con.execute(
        "SELECT * FROM documents WHERE id=? AND user_id=? AND deleted_at IS NULL",
        (doc_id, session["user_id"])
    ).fetchone()
    if not d:
        con.close()
        flash("Document was not found or is already in the recycle bin.", "error")
        return redirect(request.referrer or url_for("documents"))
    deleted_at = datetime.now().isoformat(timespec="seconds")
    con.execute("UPDATE documents SET deleted_at=? WHERE id=?", (deleted_at, doc_id))
    con.commit()
    con.close()
    log_activity("Moved to Recycle Bin", doc_id, d["original_name"], "Document can be restored from Recycle Bin.")
    flash(f"'{d['original_name']}' moved to Recycle Bin.", "success")
    return redirect(request.referrer or url_for("documents"))

@app.route("/recycle-bin")
def recycle_bin():
    if not require_login(): return redirect(url_for("login"))
    con = db()
    docs = con.execute(
        "SELECT * FROM documents WHERE user_id=? AND deleted_at IS NOT NULL ORDER BY deleted_at DESC",
        (session["user_id"],)
    ).fetchall()
    con.close()
    return render_template("recycle_bin.html", docs=docs)

@app.route("/restore/<int:doc_id>", methods=["POST"])
def restore(doc_id):
    if not require_login(): return redirect(url_for("login"))
    con = db()
    d = con.execute(
        "SELECT * FROM documents WHERE id=? AND user_id=? AND deleted_at IS NOT NULL",
        (doc_id, session["user_id"])
    ).fetchone()
    if not d:
        con.close()
        flash("Document was not found in Recycle Bin.", "error")
        return redirect(url_for("recycle_bin"))
    con.execute("UPDATE documents SET deleted_at=NULL WHERE id=?", (doc_id,))
    con.commit()
    con.close()
    log_activity("Restored", doc_id, d["original_name"], "Document restored from Recycle Bin.")
    flash(f"'{d['original_name']}' restored successfully.", "success")
    return redirect(url_for("recycle_bin"))

@app.route("/permanent-delete/<int:doc_id>", methods=["POST"])
def permanent_delete(doc_id):
    if not require_login(): return redirect(url_for("login"))
    con = db()
    d = con.execute(
        "SELECT * FROM documents WHERE id=? AND user_id=? AND deleted_at IS NOT NULL",
        (doc_id, session["user_id"])
    ).fetchone()
    if not d:
        con.close()
        flash("Document was not found in Recycle Bin.", "error")
        return redirect(url_for("recycle_bin"))
    (UPLOAD_DIR / d["stored_name"]).unlink(missing_ok=True)
    con.execute("DELETE FROM documents WHERE id=?", (doc_id,))
    con.commit()
    con.close()
    log_activity("Permanently deleted", doc_id, d["original_name"], "File permanently removed from storage.")
    flash(f"'{d['original_name']}' permanently deleted.", "success")
    return redirect(url_for("recycle_bin"))

@app.route("/empty-recycle-bin", methods=["POST"])
def empty_recycle_bin():
    if not require_login(): return redirect(url_for("login"))
    con = db()
    docs = con.execute(
        "SELECT * FROM documents WHERE user_id=? AND deleted_at IS NOT NULL",
        (session["user_id"],)
    ).fetchall()
    for d in docs:
        (UPLOAD_DIR / d["stored_name"]).unlink(missing_ok=True)
    count = len(docs)
    con.execute("DELETE FROM documents WHERE user_id=? AND deleted_at IS NOT NULL", (session["user_id"],))
    con.commit()
    con.close()
    log_activity("Emptied Recycle Bin", details=f"Permanently removed {count} document(s).")
    flash(f"Recycle Bin emptied. {count} document(s) permanently removed.", "success")
    return redirect(url_for("recycle_bin"))

@app.route("/history")
def history():
    if not require_login(): return redirect(url_for("login"))
    con = db()
    events = con.execute(
        "SELECT * FROM activity_log WHERE user_id=? ORDER BY id DESC LIMIT 250",
        (session["user_id"],)
    ).fetchall()
    con.close()
    return render_template("history.html", events=events)

@app.route("/chat")
def chat():
    if not require_login(): return redirect(url_for("login"))
    return render_template("chat.html")

@app.route("/api/chat", methods=["POST"])
def api_chat():
    if not require_login(): return jsonify({"answer":"Please sign in first."}),401
    msg=request.json.get("message","").strip().lower()
    con=db(); docs=con.execute("SELECT * FROM documents WHERE user_id=? AND deleted_at IS NULL ORDER BY id DESC",(session["user_id"],)).fetchall(); con.close()
    if not docs: return jsonify({"answer":"You don't have any documents yet. Upload a few files and I'll analyze them for you."})
    if any(x in msg for x in ["how many","total","count"]):
        return jsonify({"answer":f"You currently have **{len(docs)} documents** in DocVerse."})
    if "expir" in msg:
        exp=[d for d in docs if d["expiry_date"]]
        if not exp: return jsonify({"answer":"I couldn't find any documents with a detected expiry date."})
        return jsonify({"answer":"Documents with detected expiry dates:\n" + "\n".join(f"- {d['original_name']} — {d['expiry_date']}" for d in exp[:10])})
    if any(x in msg for x in ["education","marksheet","certificate"]):
        found=[d for d in docs if d["category"]=="Education"]
        return jsonify({"answer":f"I found **{len(found)} education document(s)**." + (("\n" + "\n".join(f"- {d['original_name']}" for d in found[:8])) if found else "")})
    if "duplicate" in msg:
        hashes={}
        for d in docs: hashes.setdefault(d["file_hash"],[]).append(d["original_name"])
        dup=[v for v in hashes.values() if len(v)>1]
        return jsonify({"answer":"No exact duplicates found." if not dup else "Possible exact duplicates:\n"+"\n".join("- "+" / ".join(v) for v in dup)})
    # Simple document search from extracted text
    terms=[w for w in re.findall(r"[a-z0-9]+",msg) if len(w)>2]
    matches=[]
    for d in docs:
        blob=(d["original_name"]+" "+d["extracted_text"]).lower()
        score=sum(1 for t in terms if t in blob)
        if score: matches.append((score,d))
    matches.sort(key=lambda x:x[0], reverse=True)
    if matches:
        return jsonify({"answer":"I found these relevant documents:\n"+"\n".join(f"- {d['original_name']} ({d['category']})" for _,d in matches[:8])})
    return jsonify({"answer":"I can search your uploaded documents, identify categories, check expiry dates, find duplicates, and summarize your collection. Try: “show my education documents”, “which documents expire soon?”, or “find duplicates”."})

@app.route("/insights")
def insights():
    if not require_login(): return redirect(url_for("login"))
    con=db(); docs=con.execute("SELECT * FROM documents WHERE user_id=? AND deleted_at IS NULL",(session["user_id"],)).fetchall(); con.close()
    missing=[]
    checks={"Education":["10th Marksheet","12th Marksheet","Degree/Diploma Certificate"],"Career":["Resume/CV","Internship/Experience Certificate"],"Identity":["Government ID","Address Proof"]}
    cats={d["category"] for d in docs}
    for cat,items in checks.items():
        if cat in cats:
            for item in items:
                if not any(k in (d["original_name"]+" "+d["extracted_text"]).lower() for d in docs for k in item.lower().replace("/"," ").split()):
                    missing.append((cat,item))
    return render_template("insights.html", docs=docs, missing=missing)

init_db()
if __name__ == "__main__":
    app.run(debug=True)
