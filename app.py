import uuid
from pathlib import Path
from io import BytesIO

from flask import Flask, render_template, request, redirect, url_for, flash, session, send_file
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename

from config import SECRET_KEY, UPLOAD_FOLDER, ALLOWED_EXTENSIONS, MAX_CONTENT_LENGTH
from utils.db_utils import (
    init_db,
    create_user,
    get_user_by_username,
    add_file_record,
    list_files_by_owner,
    list_files_shared_with,
    get_file_by_id,
    add_share,
    user_has_access,
    add_log,
    get_performance_stats,
)
from utils.crypto_utils import encrypt_bytes, decrypt_bytes, allowed_modes_for_algo


app = Flask(__name__)
app.secret_key = SECRET_KEY
app.config['MAX_CONTENT_LENGTH'] = MAX_CONTENT_LENGTH

# Inisialisasi database pada startup (idempotent)
init_db()


def allowed_file(filename: str) -> bool:
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS


@app.route('/')
def index():
    if 'user_id' in session:
        return redirect(url_for('dashboard'))
    return render_template('index.html')


@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        if not username or not password:
            flash('Username dan password wajib diisi', 'danger')
            return redirect(url_for('register'))
        if get_user_by_username(username):
            flash('Username sudah digunakan', 'danger')
            return redirect(url_for('register'))
        pw_hash = generate_password_hash(password)
        avatar = request.files.get('avatar')
        avatar_path = None
        if avatar and avatar.filename and allowed_file(avatar.filename):
            filename = secure_filename(f"avatar_{uuid.uuid4().hex}_{avatar.filename}")
            dest = Path(UPLOAD_FOLDER) / filename
            avatar.save(dest)
            avatar_path = f"uploads/{filename}"
        if create_user(username, pw_hash, avatar_path):
            flash('Registrasi berhasil. Silakan login.', 'success')
            return redirect(url_for('login'))
        flash('Registrasi gagal', 'danger')
    return render_template('register.html')


@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        passphrase = request.form.get('passphrase', '')
        user = get_user_by_username(username)
        if not user or not check_password_hash(user['password_hash'], password):
            flash('Kredensial tidak valid', 'danger')
            return redirect(url_for('login'))
        if not passphrase:
            flash('Passphrase enkripsi wajib diisi', 'danger')
            return redirect(url_for('login'))
        session['user_id'] = user['id']
        session['username'] = user['username']
        session['passphrase'] = passphrase
        flash('Login berhasil', 'success')
        return redirect(url_for('dashboard'))
    return render_template('login.html')


@app.route('/logout')
def logout():
    session.clear()
    flash('Anda telah logout', 'info')
    return redirect(url_for('index'))


@app.route('/dashboard')
def dashboard():
    if 'user_id' not in session:
        return redirect(url_for('login'))
    user_id = session['user_id']
    own_files = list_files_by_owner(user_id)
    shared_files = list_files_shared_with(user_id)
    stats = get_performance_stats()
    return render_template('dashboard.html', own_files=own_files, shared_files=shared_files, stats=stats)


@app.route('/upload', methods=['GET', 'POST'])
def upload():
    if 'user_id' not in session:
        return redirect(url_for('login'))
    if request.method == 'POST':
        if 'file' not in request.files:
            flash('Tidak ada file di request', 'danger')
            return redirect(request.url)
        file = request.files['file']
        if file.filename == '':
            flash('Nama file kosong', 'danger')
            return redirect(request.url)
        if not allowed_file(file.filename):
            flash('Tipe file tidak diizinkan', 'danger')
            return redirect(request.url)
        algorithm = request.form.get('algorithm', 'AES')
        mode = request.form.get('mode')
        if algorithm.upper() in {"AES", "DES"} and (mode is None or mode.upper() not in allowed_modes_for_algo(algorithm)):
            flash('Mode tidak valid untuk algoritma terpilih', 'danger')
            return redirect(request.url)
        if algorithm.upper() == "RC4":
            mode = None
        passphrase = session.get('passphrase')
        if not passphrase:
            flash('Passphrase sesi tidak ditemukan. Silakan login ulang.', 'danger')
            return redirect(url_for('login'))

        data = file.read()
        enc_res = encrypt_bytes(data, passphrase, algorithm, mode)

        file_id = uuid.uuid4().hex
        safe_name = secure_filename(file.filename)
        encrypted_filename = f"{file_id}_{safe_name}.bin"
        storage_path = Path(UPLOAD_FOLDER) / encrypted_filename
        with open(storage_path, 'wb') as f:
            f.write(enc_res.ciphertext)

        add_file_record(
            file_id=file_id,
            owner_id=session['user_id'],
            filename_original=safe_name,
            storage_path=f"uploads/{encrypted_filename}",
            algorithm=enc_res.algorithm,
            mode=enc_res.mode,
            salt=enc_res.salt,
            iv_or_nonce=enc_res.iv_or_nonce,
            ciphertext=enc_res.ciphertext,
            size_plain=enc_res.plaintext_size or 0,
            size_cipher=enc_res.ciphertext_size or 0,
        )

        add_log(
            user_id=session['user_id'],
            file_id=file_id,
            operation='encrypt',
            algorithm=enc_res.algorithm,
            mode=enc_res.mode,
            time_ms=enc_res.encrypt_time_ms,
            size_in=enc_res.plaintext_size,
            size_out=enc_res.ciphertext_size,
        )

        flash('File terenkripsi dan disimpan', 'success')
        return redirect(url_for('dashboard'))

    return render_template('upload.html')


@app.route('/share', methods=['POST'])
def share():
    if 'user_id' not in session:
        return redirect(url_for('login'))
    file_id = request.form.get('file_id')
    target_username = request.form.get('username')
    if not file_id or not target_username:
        flash('Masukan tidak lengkap', 'danger')
        return redirect(url_for('dashboard'))
    target_user = get_user_by_username(target_username)
    if not target_user:
        flash('User penerima tidak ditemukan', 'danger')
        return redirect(url_for('dashboard'))
    file_row = get_file_by_id(file_id)
    if not file_row or file_row['owner_id'] != session['user_id']:
        flash('Anda tidak berhak membagikan file ini', 'danger')
        return redirect(url_for('dashboard'))
    add_share(file_id, target_user['id'])
    flash('File berhasil dibagikan', 'success')
    return redirect(url_for('dashboard'))


@app.route('/decrypt/<file_id>')
def decrypt_view(file_id: str):
    if 'user_id' not in session:
        return redirect(url_for('login'))
    file_row = get_file_by_id(file_id)
    if not file_row or not user_has_access(session['user_id'], file_row):
        flash('Akses ditolak', 'danger')
        return redirect(url_for('dashboard'))

    passphrase = session.get('passphrase')
    if not passphrase:
        flash('Passphrase sesi tidak ditemukan. Silakan login ulang.', 'danger')
        return redirect(url_for('login'))

    try:
        plaintext, dec_ms = decrypt_bytes(
            ciphertext=file_row['ciphertext'],
            passphrase=passphrase,
            algorithm=file_row['algorithm'],
            mode=file_row['mode'],
            salt=file_row['salt'],
            iv_or_nonce=file_row['iv_or_nonce'],
        )
    except Exception:
        # Gagal dekripsi: kemungkinan passphrase salah atau data korup
        add_log(
            user_id=session['user_id'],
            file_id=file_id,
            operation='decrypt_failed',
            algorithm=file_row['algorithm'],
            mode=file_row['mode'],
            time_ms=None,
            size_in=file_row['size_cipher'],
            size_out=None,
        )
        flash('Dekripsi gagal: passphrase salah atau data korup.', 'danger')
        return redirect(url_for('dashboard'))

    add_log(
        user_id=session['user_id'],
        file_id=file_id,
        operation='decrypt',
        algorithm=file_row['algorithm'],
        mode=file_row['mode'],
        time_ms=dec_ms,
        size_in=file_row['size_cipher'],
        size_out=len(plaintext),
    )

    return send_file(
        BytesIO(plaintext),
        as_attachment=True,
        download_name=file_row['filename_original'],
    )


if __name__ == '__main__':
    app.run(debug=True)
