from flask import Flask, render_template, request
import hashlib
from detectml import is_malicious
import os

app = Flask(_name_)
app.config['UPLOAD_FOLDER'] = 'uploads'  # Optional: folder to save uploaded files

# Ensure upload folder exists
os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/upload', methods=['POST'])
def upload_file():
    if 'file' not in request.files:
        return render_template('index.html', result="No file uploaded")

    file = request.files['file']

    if file.filename == '':
        return render_template('index.html', result="No file selected")

    # Read the file contents to compute hash
    file_bytes = file.read()
    md5_hash = hashlib.md5(file_bytes).hexdigest()

    # Save the uploaded file (optional for logging)
    file.seek(0)
    file.save(os.path.join(app.config['UPLOAD_FOLDER'], file.filename))

    # Check against known malware hashes
    result = is_malicious(md5_hash)
    return render_template('index.html', result=result)

if _name_ == '_main_':
    app.run(debug=True)

