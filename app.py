import os
import sys

# Adicionado para forçar o hub correto do eventlet no Windows
if sys.platform == 'win32':
    os.environ['EVENTLET_HUB'] = 'selects'

import socket
import threading
import webbrowser
import zipfile
import io
import re
import shutil
import eventlet
import eventlet.wsgi
import qrcode
import tempfile
import time
from flask import (
    Flask, Response, request, render_template, jsonify, redirect, url_for,
    flash, send_from_directory, send_file, abort, session
)
from flask_socketio import SocketIO, emit
from flask_sqlalchemy import SQLAlchemy
from flask_login import (
    LoginManager, UserMixin, login_user, logout_user,
    login_required, current_user
)
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from functools import wraps
from io import BytesIO
import mimetypes
import logging
from flask_wtf.csrf import CSRFProtect

# Configuração de logging
logging.basicConfig(level=logging.DEBUG)


# --- CONFIGURAÇÃO DE CAMINHOS ---
def get_app_data_dir(app_name="DropZone"):
    """Retorna o diretório apropriado e seguro para os dados da aplicação."""
    if sys.platform == "win32":
        return os.path.join(os.environ['LOCALAPPDATA'], app_name)
    else:
        return os.path.join(os.path.expanduser('~'), '.local', 'share', app_name)


if getattr(sys, 'frozen', False):
    APP_DIR = sys._MEIPASS
else:
    APP_DIR = os.path.dirname(os.path.abspath(__file__))

DATA_DIR = get_app_data_dir("DropZone")
UPLOAD_FOLDER = os.path.join(DATA_DIR, 'uploads')
DATABASE_PATH = os.path.join(DATA_DIR, 'users.db')
STATIC_FOLDER = os.path.join(APP_DIR, 'static')
TEMPLATE_FOLDER = os.path.join(APP_DIR, 'templates')

os.makedirs(DATA_DIR, exist_ok=True)
os.makedirs(UPLOAD_FOLDER, exist_ok=True)

# --- INICIALIZAÇÃO DO FLASK ---
app = Flask(__name__, template_folder=TEMPLATE_FOLDER, static_folder=STATIC_FOLDER)
app.config.from_mapping(
    SECRET_KEY='uma-chave-secreta-muito-dificil-de-adivinhar',
    SQLALCHEMY_DATABASE_URI='sqlite:///' + DATABASE_PATH,
    SQLALCHEMY_TRACK_MODIFICATIONS=False,
    UPLOAD_FOLDER=UPLOAD_FOLDER,
    MAX_CONTENT_LENGTH=1 * 1024 * 1024 * 1024,
    MASTER_PASSWORD='87654' # Senha movida para a configuração
)

db = SQLAlchemy(app)
csrf = CSRFProtect(app)
login_manager = LoginManager(app)
login_manager.login_view = 'login'
login_manager.login_message = "Por favor, faça login para acessar esta página."
login_manager.login_message_category = "info"

# --- ESTADO GLOBAL E MODELOS ---
PARTY_MODE_ACTIVE = False
PARTY_FOLDER = '_party_mode'
socketio = SocketIO(app, cors_allowed_origins="*")


# --- MIDDLEWARE PARA HEADERS DE SEGURANÇA ---
@app.after_request
def add_security_headers(response):
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['X-Frame-Options'] = 'SAMEORIGIN'
    response.headers['X-XSS-Protection'] = '1; mode=block'
    response.headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains'

    if request.path.startswith('/api/'):
        response.headers['Cache-Control'] = 'no-cache, no-store, must-revalidate'
        response.headers['Pragma'] = 'no-cache'
        response.headers['Expires'] = '0'
    else:
        response.headers['Cache-Control'] = 'public, max-age=3600'

    return response


class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    password_hash = db.Column(db.String(256), nullable=False)

    def set_password(self, password):
        self.password_hash = generate_password_hash(password)

    def check_password(self, password):
        return check_password_hash(self.password_hash, password)


@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))


def admin_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not current_user.is_authenticated or current_user.username != 'admin':
            flash("Acesso negado. Esta área é apenas para administradores.", "danger")
            return redirect(url_for('index'))
        return f(*args, **kwargs)

    return decorated_function


# Eventos do SocketIO
@socketio.on('connect')
def handle_connect():
    socketio.emit('connected', {'data': 'Conectado'})


@socketio.on('file_changed')
def handle_file_change(data):
    socketio.emit('refresh_files', data)


# --- ROTAS DE AUTENTICAÇÃO ---
@app.route('/login', methods=['GET', 'POST'])
def login():
    if current_user.is_authenticated:
        return redirect(url_for('index'))
    if request.method == 'POST':
        user = User.query.filter_by(username=request.form.get('username')).first()
        if user and user.check_password(request.form.get('password')):
            login_user(user, remember=True)
            flash(f'Bem-vindo de volta, {user.username}!', 'success')
            return redirect(url_for('index'))
        else:
            return render_template('login.html', error='Usuário ou senha inválidos.')
    return render_template('login.html')


@app.route('/register', methods=['GET', 'POST'])
def register():
    if current_user.is_authenticated:
        return redirect(url_for('index'))
    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')
        confirm_password = request.form.get('confirm_password')

        if not username or not password or not confirm_password:
            return render_template('register.html', error="Todos os campos são obrigatórios.")
        elif len(password) < 4:
            return render_template('register.html', error="A senha deve ter no mínimo 4 caracteres.")
        elif password != confirm_password:
            return render_template('register.html', error="As senhas não coincidem.")
        elif User.query.filter_by(username=username).first():
            return render_template('register.html', error=f"O nome de usuário '{username}' já existe.")
        else:
            new_user = User(username=username)
            new_user.set_password(password)
            db.session.add(new_user)
            db.session.commit()
            flash(f"Conta '{username}' criada com sucesso! Você já pode fazer login.", "success")
            return redirect(url_for('login'))
    return render_template('register.html')


@app.route('/logout')
@login_required
def logout():
    logout_user()
    flash("Você foi desconectado com sucesso.", "info")
    return redirect(url_for('login'))


def _render_admin_panel(error=None, success=None):
    """Helper para renderizar o painel de admin com mensagens."""
    all_users = User.query.filter(User.username != 'admin').all()
    return render_template('admin.html', users=all_users, party_mode_status=PARTY_MODE_ACTIVE, error=error, success=success)

@app.route('/admin')
@login_required
@admin_required
def admin_panel():
    return _render_admin_panel()


@app.route('/admin/create_user', methods=['POST'])
@login_required
@admin_required
def create_user():
    username = request.form.get('username')
    password = request.form.get('password')
    if len(password) < 4:
        return _render_admin_panel(error="A senha deve ter no mínimo 4 caracteres.")
    if User.query.filter_by(username=username).first():
        return _render_admin_panel(error=f"O nome de usuário '{username}' já existe.")
    new_user = User(username=username)
    new_user.set_password(password)
    db.session.add(new_user)
    db.session.commit()
    return _render_admin_panel(success=f"Usuário '{username}' criado com sucesso!")


@app.route('/admin/change_password', methods=['POST'])
@login_required
@admin_required
def change_password():
    user_id = request.form.get('user_id')
    new_password = request.form.get('new_password')
    master_password = request.form.get('master_password')
    if master_password != app.config['MASTER_PASSWORD']:
        return _render_admin_panel(error="Senha mestra incorreta!")
    if not new_password or len(new_password) < 4:
        return _render_admin_panel(error="A nova senha deve ter no mínimo 4 caracteres.")
    user_to_change = User.query.get(user_id)
    if user_to_change:
        user_to_change.set_password(new_password)
        db.session.commit()
        return _render_admin_panel(success=f"Senha do usuário '{user_to_change.username}' alterada com sucesso.")
    else:
        return _render_admin_panel(error="Usuário não encontrado.")


@app.route('/admin/delete_user', methods=['POST'])
@login_required
@admin_required
def delete_user():
    user_id_to_delete = request.form.get('user_id')
    master_password = request.form.get('master_password')
    if master_password != app.config['MASTER_PASSWORD']:
        return _render_admin_panel(error="Senha mestra incorreta! Exclusão cancelada.")
    user_to_delete = User.query.get(user_id_to_delete)
    if not user_to_delete:
        return _render_admin_panel(error="Usuário não encontrado.")
    if user_to_delete.username == 'admin':
        return _render_admin_panel(error="O usuário 'admin' não pode ser excluído.")
    try:
        username = user_to_delete.username
        user_upload_path = os.path.join(app.config['UPLOAD_FOLDER'], username)
        db.session.delete(user_to_delete)
        db.session.commit()
        if os.path.exists(user_upload_path):
            shutil.rmtree(user_upload_path)
        return _render_admin_panel(success=f"Usuário '{username}' e todos os seus arquivos foram excluídos com sucesso.")
    except Exception as e:
        db.session.rollback()
        return _render_admin_panel(error=f"Ocorreu um erro ao excluir o usuário: {e}")


@app.route('/admin/toggle_party_mode', methods=['POST'])
@login_required
@admin_required
def toggle_party_mode():
    global PARTY_MODE_ACTIVE
    PARTY_MODE_ACTIVE = not PARTY_MODE_ACTIVE
    party_path = os.path.join(app.config['UPLOAD_FOLDER'], PARTY_FOLDER)
    if PARTY_MODE_ACTIVE:
        os.makedirs(party_path, exist_ok=True)
        return _render_admin_panel(success="Modo Festa ATIVADO!")
    else:
        return _render_admin_panel(success="Modo Festa DESATIVADO.")


# --- ROTAS PRINCIPAIS ---
@app.route('/')
@app.route('/<path:subpath>')
@login_required
def index(subpath=''):
    return render_template('index_autenticado.html', is_admin=(current_user.username == 'admin'))


def get_user_path(path=''):
    user_base_dir = os.path.join(app.config['UPLOAD_FOLDER'], current_user.username)
    os.makedirs(user_base_dir, exist_ok=True)

    if not path:
        return user_base_dir

    safe_path = os.path.normpath(os.path.join(user_base_dir, path))

    if not safe_path.startswith(os.path.abspath(user_base_dir) + os.sep) and safe_path != os.path.abspath(
            user_base_dir):
        abort(403)

    return safe_path


@app.route('/api/files/', defaults={'subpath': ''})
@app.route('/api/files/<path:subpath>')
@login_required
def list_files(subpath):
    try:
        current_path = get_user_path(subpath)
        if not os.path.isdir(current_path):
            return jsonify({'error': 'Caminho não encontrado'}), 404

        items = []
        for item in sorted(os.listdir(current_path)):
            item_path = os.path.join(current_path, item)
            items.append({
                'name': item,
                'is_dir': os.path.isdir(item_path),
                'size': os.path.getsize(item_path) if os.path.isfile(item_path) else 0,
                'modified': os.path.getmtime(item_path)
            })

        breadcrumb = [{'name': 'Início', 'path': ''}]
        if subpath:
            parts = subpath.split('/')
            for i, part in enumerate(parts):
                breadcrumb.append({'name': part, 'path': '/'.join(parts[:i + 1])})

        return jsonify({
            'items': items,
            'breadcrumb': breadcrumb,
            'current_path': subpath,
            'username': current_user.username
        })

    except Exception as e:
        app.logger.error(f"Erro ao listar arquivos: {str(e)}")
        return jsonify({'error': 'Erro interno do servidor'}), 500


def handle_existing_path(path):
    """
    Gera um novo caminho se o fornecido já existir, anexando _1, _2, etc.
    Funciona para arquivos e diretórios.
    """
    if not os.path.exists(path):
        return path

    parent_dir = os.path.dirname(path)
    base_name = os.path.basename(path)

    # Separa nome e extensão para arquivos, ou trata pastas como nomes sem extensão
    if os.path.isdir(path) or '.' not in base_name:
        name, ext = base_name, ''
    else:
        name, ext = os.path.splitext(base_name)

    counter = 1
    while True:
        new_base_name = f"{name}_{counter}{ext}" if ext else f"{name}_{counter}"
        new_path = os.path.join(parent_dir, new_base_name)
        if not os.path.exists(new_path):
            return new_path
        counter += 1


def extract_zip_logic(zip_file_path, extract_to_path, conflict_resolution, original_filename=None):
    """Lógica de extração de ZIP, reutilizável."""
    if not zipfile.is_zipfile(zip_file_path):
        return {'status': 'error', 'message': 'O arquivo não é um ZIP válido'}

    # Usa o nome do arquivo original se fornecido, senão deriva do caminho do arquivo
    base_name = original_filename if original_filename else os.path.basename(zip_file_path)
    folder_name = os.path.splitext(base_name)[0]
    final_extract_path = os.path.join(extract_to_path, folder_name)

    if os.path.exists(final_extract_path):
        if not conflict_resolution:
            return {'status': 'conflict', 'message': f'A pasta de destino "{folder_name}" já existe.'}
        if conflict_resolution == 'overwrite':
            shutil.rmtree(final_extract_path)
        elif conflict_resolution == 'rename':
            final_extract_path = handle_existing_path(final_extract_path)

    with zipfile.ZipFile(zip_file_path, 'r') as zip_ref:
        zip_ref.extractall(final_extract_path)

    return {'status': 'success', 'message': f'Arquivo ZIP descompactado para "{os.path.basename(final_extract_path)}"'}

# =======================================================================
# INÍCIO DO BLOCO PARA SUBSTITUIR - ROTA DE UPLOAD
# =======================================================================

@app.route('/upload', defaults={'subpath': ''}, methods=['POST'])
@app.route('/upload/<path:subpath>', methods=['POST'])
@login_required
def upload_file(subpath=''):
    upload_path = get_user_path(subpath)
    os.makedirs(upload_path, exist_ok=True)
    conflict_resolution = request.form.get('conflict_resolution')
    upload_mode = request.form.get('upload_mode', 'files')

    try:
        # Modo 1: Upload de arquivos padrão
        if upload_mode == 'files':
            files = request.files.getlist('file')
            if not files or all(f.filename == '' for f in files):
                return jsonify({'status': 'error', 'message': 'Nenhum arquivo selecionado.'}), 400

            uploaded_files_count = 0
            for file in files:
                if not file.filename: continue
                original_filename = secure_filename(file.filename)
                file_path = os.path.join(upload_path, original_filename)

                if os.path.exists(file_path):
                    if not conflict_resolution:
                        return jsonify({'status': 'conflict', 'message': f'O arquivo "{original_filename}" já existe.'})
                    
                    if conflict_resolution == 'overwrite':
                        # Garante que o item existente seja removido antes de salvar.
                        if os.path.isdir(file_path):
                            shutil.rmtree(file_path)
                        else:
                            os.remove(file_path)
                    elif conflict_resolution == 'rename':
                        file_path = handle_existing_path(file_path)

                file.save(file_path)
                uploaded_files_count += 1

            if uploaded_files_count > 0:
                socketio.emit('refresh_files', {'path': subpath})
                return jsonify({'status': 'success', 'message': f'{uploaded_files_count} arquivo(s) enviados com sucesso!'})
            return jsonify({'status': 'info', 'message': 'Nenhum arquivo novo foi enviado.'})

        # Modo 2: Upload de pasta com estrutura
        elif upload_mode == 'folder':
            files = request.files.getlist('file')
            folder_name = secure_filename(request.form.get('folder_name'))
            if not files or not folder_name:
                return jsonify({'status': 'error', 'message': 'Dados da pasta inválidos.'}), 400

            target_folder_path = os.path.join(upload_path, folder_name)
            if os.path.exists(target_folder_path) and not conflict_resolution:
                return jsonify({'status': 'conflict', 'message': f'A pasta "{folder_name}" já existe.'})

            if os.path.exists(target_folder_path):
                if conflict_resolution == 'overwrite':
                    shutil.rmtree(target_folder_path)
                elif conflict_resolution == 'rename':
                    target_folder_path = handle_existing_path(target_folder_path)

            for file in files:
                relative_path = secure_filename(file.filename)
                final_path = os.path.join(target_folder_path, relative_path)
                os.makedirs(os.path.dirname(final_path), exist_ok=True)
                file.save(final_path)

            socketio.emit('refresh_files', {'path': subpath}) # Corrigido para usar o nome da pasta real
            return jsonify({'status': 'success', 'message': f'Pasta "{folder_name}" enviada com sucesso!'})

        # Modo 3: Upload de pasta e compactação em ZIP
        elif upload_mode == 'compress_folder':
            files = request.files.getlist('file')
            folder_name = secure_filename(request.form.get('folder_name'))
            if not files or not folder_name:
                return jsonify({'status': 'error', 'message': 'Dados da pasta inválidos.'}), 400

            zip_filename = f"{folder_name}.zip"
            zip_path = os.path.join(upload_path, zip_filename)

            if os.path.exists(zip_path):
                if not conflict_resolution:
                    return jsonify({'status': 'conflict', 'message': f'O arquivo "{zip_filename}" já existe.'})
                
                if conflict_resolution == 'overwrite':
                    os.remove(zip_path)
                elif conflict_resolution == 'rename':
                    zip_path = handle_existing_path(zip_path)

            with zipfile.ZipFile(zip_path, 'w', zipfile.ZIP_DEFLATED) as zipf:
                for file in files:
                    relative_path = file.filename
                    zipf.writestr(relative_path, file.read())

            socketio.emit('refresh_files', {'path': subpath})
            return jsonify({'status': 'success', 'message': f'Pasta "{folder_name}" enviada como "{os.path.basename(zip_path)}"!'})

        # Modo 4: Upload de ZIP e extração
        elif upload_mode == 'extract_zip':
            file = request.files.get('file')
            if not file or not file.filename.endswith('.zip'):
                return jsonify({'status': 'error', 'message': 'Por favor, envie um arquivo .zip.'}), 400

            original_zip_filename = secure_filename(file.filename)

            with tempfile.NamedTemporaryFile(delete=False, suffix='.zip') as tmp:
                file.save(tmp)
                tmp_path = tmp.name

            result = extract_zip_logic(tmp_path, upload_path, conflict_resolution, original_filename=original_zip_filename)
            os.remove(tmp_path)
            if result.get('status') == 'success':
                socketio.emit('refresh_files', {'path': subpath})
            return jsonify(result)

        return jsonify({'status': 'error', 'message': 'Modo de upload inválido.'}), 400

    except Exception as e:
        app.logger.error(f"Erro no upload: {str(e)}")
        return jsonify({'status': 'error', 'message': f'Erro no servidor durante o upload: {e}'}), 500


# =======================================================================
# INÍCIO DO BLOCO PARA ADICIONAR - NOVAS ROTAS DE API
# =======================================================================

@app.route('/api/file_exists/<path:subpath>/<filename>')
@login_required
def api_check_file_exists(subpath, filename):
    # O 'null' como string vem do JS quando o currentPath é vazio
    path = subpath if subpath != 'null' else ''
    full_path = os.path.join(get_user_path(path), secure_filename(filename))
    return jsonify({'exists': os.path.exists(full_path)})

@app.route('/api/can_preview/<path:path>')
@login_required
def api_can_preview_file(path):
    full_path = get_user_path(path)
    if not os.path.exists(full_path) or os.path.isdir(full_path):
        return jsonify({'can_preview': False})

    if path.lower().endswith('.zip'):
        return jsonify({'can_preview': True})

    mime_type, _ = mimetypes.guess_type(full_path)
    if not mime_type:
        return jsonify({'can_preview': False})

    # Lista de tipos de arquivo que o navegador consegue renderizar
    previewable_types = [
        'image/', 'text/', 'application/pdf', 'video/mp4',
        'video/webm', 'video/ogg', 'audio/'
    ]
    can_preview = any(mime_type.startswith(t) for t in previewable_types)
    return jsonify({'can_preview': can_preview})

# =======================================================================
# FIM DO BLOCO PARA ADICIONAR
# =======================================================================

@app.route('/api/zip_contents/<path:path>')
@login_required
def api_zip_contents(path):
    full_path = get_user_path(path)
    if not os.path.exists(full_path):
        return jsonify({'error': 'Arquivo não encontrado.'}), 404
    if not zipfile.is_zipfile(full_path):
        return jsonify({'error': 'O arquivo não é um ZIP válido.'}), 400
    try:
        with zipfile.ZipFile(full_path, 'r') as zip_ref:
            contents = sorted(zip_ref.namelist())
        return jsonify({'contents': contents})
    except Exception as e:
        app.logger.error(f"Erro ao ler conteúdo do ZIP: {e}")
        return jsonify({'error': 'Não foi possível ler o arquivo ZIP.'}), 500


@app.route('/download/<path:path>')
@login_required
def download_item(path):
    try:
        full_path = get_user_path(path)
        if not os.path.exists(full_path):
            abort(404)

        if os.path.isdir(full_path):
            memory_file = BytesIO()
            with zipfile.ZipFile(memory_file, 'w', zipfile.ZIP_DEFLATED) as zf:
                for root, _, files in os.walk(full_path):
                    for file in files:
                        file_path = os.path.join(root, file)
                        arcname = os.path.relpath(file_path, os.path.dirname(full_path))
                        zf.write(file_path, arcname)
            memory_file.seek(0)
            return send_file(
                memory_file,
                download_name=f'{os.path.basename(path)}.zip',
                as_attachment=True
            )
        else:
            return send_from_directory(
                os.path.dirname(full_path),
                os.path.basename(full_path),
                as_attachment=True
            )

    except Exception as e:
        app.logger.error(f"Erro no download: {str(e)}")
        return jsonify({"status": "danger", "message": "Erro ao realizar o download."}), 500


@app.route('/preview/<path:path>')
@login_required
def preview_file(path):
    try:
        full_path = get_user_path(path)
        if not os.path.exists(full_path) or os.path.isdir(full_path):
            abort(404)
        
        # A rota /api/can_preview já validou se o arquivo é visualizável.
        # Aqui, simplesmente servimos o arquivo e deixamos o navegador (dentro do iframe)
        # decidir como renderizá-lo com base no seu tipo MIME.
        # O `send_file` por padrão não envia como anexo, o que é perfeito para previews.
        return send_file(full_path)
        
    except Exception as e:
        app.logger.error(f"Erro na pré-visualização: {str(e)}")
        abort(404)


@app.route('/compress/<path:path>', methods=['POST'])
@login_required
def compress_item(path):
    try:
        data = request.get_json(silent=True) or {}
        conflict_resolution = data.get('conflict_resolution')

        full_path = get_user_path(path)
        if not os.path.exists(full_path):
            return jsonify({'error': 'Item não encontrado'}), 404

        item_name = os.path.basename(path)
        zip_filename = f"{os.path.splitext(item_name)[0] if os.path.isfile(full_path) else item_name}.zip"
        zip_path = os.path.join(os.path.dirname(full_path), zip_filename)

        if os.path.exists(zip_path) and not conflict_resolution:
            return jsonify({'status': 'conflict', 'message': f'O arquivo "{zip_filename}" já existe.'})

        if os.path.exists(zip_path):
            if conflict_resolution == 'overwrite':
                os.remove(zip_path)
            elif conflict_resolution == 'rename':
                zip_path = handle_existing_path(zip_path)

        with zipfile.ZipFile(zip_path, 'w', zipfile.ZIP_DEFLATED) as zipf:
            if os.path.isdir(full_path):
                for root, _, files in os.walk(full_path):
                    for file in files:
                        file_path = os.path.join(root, file)
                        arcname = os.path.relpath(file_path, full_path)
                        zipf.write(file_path, arcname)
            else:
                zipf.write(full_path, item_name)
            message = f"Item '{item_name}' compactado como '{os.path.basename(zip_path)}'!"

        parent_path = os.path.dirname(path) if '/' in path else ''
        socketio.emit('refresh_files', {'path': parent_path})

        return jsonify({"status": "success", "message": message})
    except Exception as e:
        return jsonify({"status": "error", "message": f"Erro ao compactar: {str(e)}"}), 500


@app.route('/extract_zip/<path:zip_path>', methods=['POST'])
@login_required
def extract_existing_zip(zip_path):
    try:
        data = request.get_json(silent=True) or {}
        conflict_resolution = data.get('conflict_resolution')
        full_path = get_user_path(zip_path)
        if not os.path.exists(full_path):
            return jsonify({'status': 'error', 'message': 'Arquivo não encontrado'}), 404

        result = extract_zip_logic(full_path, os.path.dirname(full_path), conflict_resolution)
        if result.get('status') == 'success':
            parent_path = os.path.dirname(zip_path) if '/' in zip_path else ''
            socketio.emit('refresh_files', {'path': parent_path})
        return jsonify(result)
    except Exception as e:
        app.logger.error(f"Erro ao descompactar: {str(e)}")
        return jsonify({'status': 'error', 'message': f'Erro interno do servidor: {e}'}), 500

@app.route('/delete/<path:path>', methods=['POST'])
@login_required
def delete_item(path):
    try:
        full_path = get_user_path(path)
        if not os.path.exists(full_path):
            return jsonify({'status': 'error', 'message': 'Item não encontrado.'}), 404

        if os.path.isdir(full_path):
            shutil.rmtree(full_path)
        else:
            os.remove(full_path)

        parent_path = os.path.dirname(path) if '/' in path else ''
        socketio.emit('refresh_files', {'path': parent_path})

        return jsonify({'status': 'success', 'message': f'"{os.path.basename(path)}" foi apagado.'})
    except Exception as e:
        return jsonify({'status': 'error', 'message': f'Erro ao apagar: {e}'}), 500


@app.route('/move/<path:source_path>', methods=['POST'])
@login_required
def move_item(source_path):
    try:
        data = request.get_json()
        target_dir_path = data.get('target_path', '')
        resolution = data.get('conflict_resolution')

        source_full_path = get_user_path(source_path)
        target_full_path = os.path.join(get_user_path(target_dir_path), os.path.basename(source_path))

        if not os.path.exists(source_full_path):
            return jsonify({"status": "error", "message": "Item de origem não encontrado."}), 404

        if os.path.exists(target_full_path) and not resolution:
            item_name = os.path.basename(source_path)
            return jsonify({'status': 'conflict', 'message': f'Um item chamado "{item_name}" já existe no destino.'})

        if os.path.exists(target_full_path):
            if resolution == 'overwrite':
                if os.path.isdir(target_full_path):
                    shutil.rmtree(target_full_path)
                else:
                    os.remove(target_full_path)
            elif resolution == 'rename':
                target_full_path = handle_existing_path(target_full_path)

        shutil.move(source_full_path, target_full_path)

        socketio.emit('refresh_files', {'path': target_dir_path})
        socketio.emit('refresh_files', {'path': os.path.dirname(source_path)})

        return jsonify({"status": "success", "message": "Item movido com sucesso."})

    except Exception as e:
        return jsonify({"status": "error", "message": f"Erro ao mover: {e}"}), 500


@app.route('/api/batch/delete', methods=['POST'])
@login_required
def batch_delete_items():
    try:
        data = request.get_json()
        paths_to_delete = data.get('paths', [])
        if not paths_to_delete:
            return jsonify({'status': 'error', 'message': 'Nenhum item selecionado para exclusão.'}), 400

        deleted_count = 0
        errors = []
        for path in paths_to_delete:
            try:
                full_path = get_user_path(path)
                if os.path.exists(full_path):
                    if os.path.isdir(full_path):
                        shutil.rmtree(full_path)
                    else:
                        os.remove(full_path)
                    deleted_count += 1
            except Exception as e:
                errors.append(f'Erro ao apagar "{os.path.basename(path)}": {e}')

        if errors:
            message = f'{deleted_count} item(s) apagados. Erros: {". ".join(errors)}'
            status = 'error'
        else:
            message = f'{deleted_count} item(s) apagados com sucesso.'
            status = 'success'

        parent_path = os.path.dirname(paths_to_delete[0]) if '/' in paths_to_delete[0] else ''
        socketio.emit('refresh_files', {'path': parent_path})

        return jsonify({'status': status, 'message': message})

    except Exception as e:
        return jsonify({'status': 'error', 'message': f'Erro no processo em lote: {e}'}), 500


@app.route('/api/batch/move', methods=['POST'])
@login_required
def batch_move_items():
    try:
        data = request.get_json()
        source_paths = data.get('paths', [])
        target_dir_path = data.get('target_path', '')
        resolution = data.get('conflict_resolution')

        if not source_paths:
            return jsonify({'status': 'error', 'message': 'Nenhum item de origem selecionado.'}), 400

        # Lógica para item único (com diálogo de conflito)
        if len(source_paths) == 1:
            source_path = source_paths[0]
            source_full_path = get_user_path(source_path)
            target_full_path = os.path.join(get_user_path(target_dir_path), os.path.basename(source_path))

            if not os.path.exists(source_full_path):
                return jsonify({"status": "error", "message": "Item de origem não encontrado."}), 404

            if os.path.exists(target_full_path) and not resolution:
                item_name = os.path.basename(source_path)
                return jsonify({'status': 'conflict', 'message': f'Um item chamado "{item_name}" já existe no destino.'})

            if os.path.exists(target_full_path):
                if resolution == 'overwrite':
                    if os.path.isdir(target_full_path): shutil.rmtree(target_full_path)
                    else: os.remove(target_full_path)
                elif resolution == 'rename':
                    target_full_path = handle_existing_path(target_full_path)

            shutil.move(source_full_path, target_full_path)
            message = "Item movido com sucesso."
            status = "success"

        # Lógica para múltiplos itens (sem diálogo, falha em caso de conflito)
        else:
            moved_count, errors = 0, []
            target_dir_full_path = get_user_path(target_dir_path)

            for source_path in source_paths:
                target_full_path = os.path.join(target_dir_full_path, os.path.basename(source_path))
                if os.path.exists(target_full_path):
                    errors.append(f'Já existe um item chamado "{os.path.basename(source_path)}" no destino.')
            if errors:
                return jsonify({'status': 'error', 'message': f'Conflitos encontrados: {". ".join(errors)} Não foi possível mover.'}), 400

            for source_path in source_paths:
                try:
                    source_full_path = get_user_path(source_path)
                    if not os.path.exists(source_full_path):
                        errors.append(f'Item "{os.path.basename(source_path)}" não encontrado.'); continue
                    shutil.move(source_full_path, target_dir_full_path)
                    moved_count += 1
                except Exception as e:
                    errors.append(f'Erro ao mover "{os.path.basename(source_path)}": {e}')

            status = 'error' if errors else 'success'
            message = f'{moved_count} item(s) movidos. Erros: {". ".join(errors)}' if errors else f'{moved_count} item(s) movidos com sucesso.'

        # Emite sinal para atualizar a interface
        socketio.emit('refresh_files', {'path': target_dir_path})
        unique_source_dirs = set(os.path.dirname(p) if '/' in p else '' for p in source_paths)
        for d in unique_source_dirs:
            socketio.emit('refresh_files', {'path': d})

        return jsonify({'status': status, 'message': message})
    except Exception as e:
        app.logger.error(f"Erro na movimentação em lote: {str(e)}")
        return jsonify({'status': 'error', 'message': f'Erro no processo em lote: {e}'}), 500


@app.route('/api/batch/download', methods=['POST'])
@login_required
def batch_download_items():
    try:
        paths = request.form.getlist('paths')
        if not paths:
            flash("Nenhum item selecionado para download.", "danger")
            return redirect(request.referrer or url_for('index'))

        memory_file = BytesIO()
        user_root = get_user_path()

        with zipfile.ZipFile(memory_file, 'w', zipfile.ZIP_DEFLATED) as zf:
            for path in paths:
                full_path = get_user_path(path)
                if os.path.exists(full_path):
                    if os.path.isdir(full_path):
                        for root, _, files in os.walk(full_path):
                            for file in files:
                                file_path = os.path.join(root, file)
                                arcname = os.path.relpath(file_path, user_root)
                                zf.write(file_path, arcname)
                    else:
                        arcname = os.path.relpath(full_path, user_root)
                        zf.write(full_path, arcname)

        memory_file.seek(0)
        return send_file(
            memory_file,
            download_name='DropZone_Selecao.zip',
            as_attachment=True
        )
    except Exception as e:
        app.logger.error(f"Erro no download em lote: {str(e)}")
        flash("Ocorreu um erro ao criar o arquivo ZIP.", "danger")
        return redirect(request.referrer or url_for('index'))


@app.route('/create_folder', defaults={'subpath': ''}, methods=['POST'])
@app.route('/create_folder/<path:subpath>', methods=['POST'])
@login_required
def create_folder(subpath):
    try:
        folder_name = request.form.get('folder_name')
        if not folder_name or not folder_name.strip():
            return jsonify({'status': 'error', 'message': 'O nome da pasta não pode ser vazio.'}), 400

        safe_folder_name = secure_filename(folder_name.strip())
        parent_path = get_user_path(subpath)
        new_folder_path = os.path.join(parent_path, safe_folder_name)

        if os.path.exists(new_folder_path):
            return jsonify({'status': 'error', 'message': f'A pasta "{safe_folder_name}" já existe.'}), 400

        os.makedirs(new_folder_path)
        socketio.emit('refresh_files', {'path': subpath})

        return jsonify({'status': 'success', 'message': f'Pasta "{safe_folder_name}" criada com sucesso!'})
    except Exception as e:
        return jsonify({'status': 'error', 'message': f'Erro ao criar pasta: {e}'}), 500


@app.route('/rename/<path:item_path>', methods=['POST'])
@login_required
def rename_item(item_path):
    try:
        new_name = request.form.get('new_name')
        if not new_name or not new_name.strip():
            return jsonify({'status': 'error', 'message': 'O novo nome não pode ser vazio.'}), 400

        safe_new_name = secure_filename(new_name.strip())
        full_path = get_user_path(item_path)

        if not os.path.exists(full_path):
            return jsonify({'status': 'error', 'message': 'Item não encontrado.'}), 404

        parent_dir = os.path.dirname(full_path)
        new_full_path = os.path.join(parent_dir, safe_new_name)

        if os.path.exists(new_full_path):
            return jsonify({'status': 'error', 'message': 'Já existe um item com esse nome.'}), 400

        os.rename(full_path, new_full_path)

        # Emitir evento de atualização via WebSocket
        parent_path = os.path.dirname(item_path) if '/' in item_path else ''
        socketio.emit('refresh_files', {'path': parent_path})

        return jsonify({'status': 'success', 'message': f'Item renomeado para "{safe_new_name}"!'})
    except Exception as e:
        return jsonify({'status': 'error', 'message': f'Erro ao renomear: {e}'}), 500


@app.route('/api/search')
@login_required
def search_files():
    try:
        query = request.args.get('q', '').strip()
        if not query:
            return jsonify({'items': []})

        user_root = get_user_path()
        search_results = []
        query_lower = query.lower()

        for root, dirs, files in os.walk(user_root):
            # Para evitar pesquisar em pastas especiais
            if PARTY_FOLDER in dirs:
                dirs.remove(PARTY_FOLDER)

            # Pesquisa em diretórios
            for dir_name in dirs:
                if query_lower in dir_name.lower():
                    full_path = os.path.join(root, dir_name)
                    relative_path = os.path.relpath(full_path, user_root)
                    search_results.append({
                        'name': dir_name, 'path': relative_path.replace('\\', '/'),
                        'is_dir': True, 'size': 0, 'modified': os.path.getmtime(full_path)
                    })

            # Pesquisa em arquivos
            for file_name in files:
                if query_lower in file_name.lower():
                    full_path = os.path.join(root, file_name)
                    relative_path = os.path.relpath(full_path, user_root)
                    search_results.append({
                        'name': file_name, 'path': relative_path.replace('\\', '/'),
                        'is_dir': False, 'size': os.path.getsize(full_path),
                        'modified': os.path.getmtime(full_path)
                    })
        return jsonify({'items': search_results, 'query': query})
    except Exception as e:
        app.logger.error(f"Erro na pesquisa: {str(e)}")
        return jsonify({'error': 'Erro interno do servidor durante a pesquisa'}), 500

# --- ROTAS DO MODO FESTA ---
@app.route('/party')
def party_index():
    if not PARTY_MODE_ACTIVE:
        flash("O Modo Festa não está ativo no momento.", "info")
        return redirect(url_for('login'))
    return render_template('party.html')


@app.route('/api/party/files')
def party_list_files():
    if not PARTY_MODE_ACTIVE:
        return jsonify({'error': 'Modo festa inativo'}), 403
    party_path = os.path.join(app.config['UPLOAD_FOLDER'], PARTY_FOLDER)
    if not os.path.exists(party_path):
        os.makedirs(party_path)
    files = [f for f in sorted(os.listdir(party_path)) if os.path.isfile(os.path.join(party_path, f))]
    return jsonify({'files': files})


@app.route('/party/upload', methods=['POST'])
def party_upload():
    if not PARTY_MODE_ACTIVE:
        return jsonify({'error': 'Modo festa inativo'}), 403
    party_path = os.path.join(app.config['UPLOAD_FOLDER'], PARTY_FOLDER)
    files = request.files.getlist('file')
    if not files or files[0].filename == '':
        return jsonify({'status': 'error', 'message': 'Nenhum arquivo selecionado.'}), 400
    for file in files:
        file.save(os.path.join(party_path, secure_filename(file.filename)))
    return jsonify({'status': 'success', 'message': f'{len(files)} arquivo(s) enviados!'})


@app.route('/party/download/<filename>')
def party_download(filename):
    if not PARTY_MODE_ACTIVE:
        abort(403)
    party_path = os.path.join(app.config['UPLOAD_FOLDER'], PARTY_FOLDER)
    return send_from_directory(party_path, filename, as_attachment=True)


# --- ROTAS DE QR CODE ---
def get_local_ip():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(0)
    try:
        s.connect(('10.255.255.255', 1))
        IP = s.getsockname()[0]
    except Exception:
        IP = '127.0.0.1'
    finally:
        s.close()
    return IP


@app.route('/qr_code_page/<page_type>')
def qr_code_page(page_type):
    ip = get_local_ip()
    if page_type == 'login':
        return render_template(
            'qr_code_page.html',
            title="Acesso Geral",
            description="Escaneie para abrir a tela de login em qualquer dispositivo na sua rede.",
            qr_code_url=url_for('generate_qr_image', url_type='login', _external=True)
        )
    elif page_type == 'party':
        if not PARTY_MODE_ACTIVE:
            flash("O Modo Festa não está ativo no momento.", "info")
            return redirect(url_for('admin_panel'))
        return render_template(
            'qr_code_page.html',
            title="Acesso ao Modo Festa",
            description="Escaneie para permitir que convidados enviem arquivos para a pasta compartilhada.",
            qr_code_url=url_for('generate_qr_image', url_type='party', _external=True)
        )
    else:
        abort(404)


@app.route('/qr_image/<url_type>')
def generate_qr_image(url_type):
    ip = get_local_ip()
    if url_type == 'login':
        url = f"http://{ip}:5000/login"
    elif url_type == 'party':
        url = f"http://{ip}:5000/party"
    else:
        abort(404)
    img_buf = BytesIO()
    qrcode.make(url).save(img_buf, 'PNG')
    img_buf.seek(0)
    return send_file(img_buf, mimetype='image/png')


@app.route('/api/personal_qr_code')
@login_required
def personal_qr_code():
    login_token_url = f"http://{get_local_ip()}:5000/autologin?user={current_user.username}&token={current_user.password_hash}"
    img_buf = BytesIO()
    qrcode.make(login_token_url).save(img_buf, 'PNG')
    img_buf.seek(0)
    return send_file(img_buf, mimetype='image/png')


@app.route('/autologin')
def autologin():
    user = User.query.filter_by(username=request.args.get('user')).first()
    if user and user.password_hash == request.args.get('token'):
        login_user(user, remember=True)
        return redirect(url_for('index'))
    else:
        flash("Link de login automático inválido ou expirado.", "danger")
        return redirect(url_for('login'))


# --- INICIALIZAÇÃO ---
def setup_application():
    with app.app_context():
        db.create_all()
        if User.query.count() == 0:
            print("Banco de dados vazio. Criando usuário 'admin' padrão...")
            admin_user = User(username='admin')
            admin_user.set_password('admin')
            db.session.add(admin_user)
            db.session.commit()
            print("Usuário 'admin' criado.")


def open_browser():
    webbrowser.open_new(f"http://127.0.0.1:5000/login")


if __name__ == '__main__':
    setup_application()
    if getattr(sys, 'frozen', False):
        threading.Timer(1.2, open_browser).start()
    local_ip = get_local_ip()
    print("*" * 50)
    print("DropZone - Servidor de arquivos iniciado!")
    print(f"Acesse localmente em: http://127.0.0.1:5000")
    print(f"Acesse na rede Wi-Fi em: http://{local_ip}:5000")
    print(f"QR Code para login: http://{local_ip}:5000/qr_code_page/login")
    print("*" * 50)
    # Modificado para evitar crash em modo janela
    if getattr(sys, 'frozen', False):
        # Em modo 'congelado' (executável), não há um stderr real, então o log falha.
        # Redirecionamos o log do eventlet para devnull.
        with open(os.devnull, 'w') as devnull:
            eventlet.wsgi.server(eventlet.listen(('0.0.0.0', 5000)), app, log=devnull)
    else:
        # Em modo de desenvolvimento, continue logando no console.
        eventlet.wsgi.server(eventlet.listen(('0.0.0.0', 5000)), app)
