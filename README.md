# DocVerse AI — Intelligent Document Organizer

A professional AIML-style document management project built with Python + Flask + SQLite.

## Features
- Login and registration
- Multi-file upload
- AI-style document classification
- Automatic meaningful renaming
- Duplicate detection using SHA-256
- Expiry-date detection
- Sensitive-information detection
- Importance/priority detection
- Document search
- AI document chatbot
- Missing-document insights
- Dashboard analytics
- Professional responsive UI
- Local SQLite storage

## Run in VS Code

1. Open this folder in VS Code.
2. Create a virtual environment:
   `python -m venv .venv`
3. Activate it on Windows PowerShell:
   `.venv\Scripts\Activate.ps1`
4. Install packages:
   `pip install -r requirements.txt`
5. Start:
   `python app.py`
6. Open:
   `http://127.0.0.1:5000`
7. Create an account and upload sample documents.

## Python 3.14
The application code is designed to be simple and Python 3.14 friendly (using pypdf for PDF extraction). If a third-party package does not yet have a wheel for your exact Python 3.14 environment, use Python 3.12/3.13 for the dependency installation while keeping the project code unchanged.

## Notes
Scanned image OCR is intentionally left as an extension point. For a college project, you can add Tesseract/EasyOCR later. The current version extracts text from TXT, PDF and DOCX when the optional parsers are installed.


## v2 improvements
Password visibility, forgot/reset password, responsive mobile UI, camera scanner, browser OCR on scan, image/PDF preview, upload timestamps, unique DocVerse logo, and creator credit for Yogesh Vadnere.

## DocVerse v3 additions
- Fixed delete behavior by replacing destructive delete with a Recycle Bin.
- Restore documents from Recycle Bin.
- Permanently delete one document or empty the entire bin.
- Added an Activity History/Audit Trail with date and time.
- Logged sign-in, sign-out, upload, recycle, restore and permanent-delete actions.
- Active document views automatically exclude recycled documents.
- Added recovery/status UI and more polished responsive cards.

### v3.1 reliability fixes
- Corrected Recycle Bin filtering.
- Added deleted-file image preview.
- Prevented nested SQLite writes during upload activity logging.
