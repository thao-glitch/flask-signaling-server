"""
Flask + Flask-SocketIO Signaling Server for WebRTC

This server handles real-time WebRTC signaling:
- User verification against Django backend
- WebRTC offer/answer exchange
- ICE candidate forwarding
- Room state management
- Silent admin monitoring
"""
import os
import logging
from datetime import datetime
import hashlib
import requests
from functools import wraps


def _load_env():
    env_path = os.path.join(os.path.dirname(os.path.dirname(__file__)), '.env')
    if os.path.exists(env_path):
        with open(env_path) as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith('#') or '=' not in line:
                    continue
                key, _, val = line.partition('=')
                os.environ[key.strip()] = val.strip()


_load_env()

from flask import Flask, request, jsonify, session, redirect, url_for, render_template_string
from flask_socketio import SocketIO, emit, join_room, leave_room, rooms
from flask_cors import CORS

# Use standard threading instead of eventlet to fix 'ssl.wrap_socket' AttributeError on Python 3.14
# Removed eventlet monkey_patch() and changed async_mode to 'threading'


# ============================================================================
# Configuration
# ============================================================================

DJANGO_BASE_URL = os.environ.get('DJANGO_BASE_URL', 'http://localhost:8000')
DJANGO_VERIFY_ENDPOINT = f'{DJANGO_BASE_URL}/video/api/verify-session/'
DJANGO_UPDATE_ENDPOINT = f'{DJANGO_BASE_URL}/video/api/update-session-users/'
SHARED_SECRET = os.environ.get('FLASK_DJANGO_SECRET', 'your-shared-secret-key-change-in-production')

# ============================================================================
# Setup Flask and SocketIO
# ============================================================================

app = Flask(__name__)
app.config['SECRET_KEY'] = os.environ.get('SECRET_KEY', os.environ.get('FLASK_SECRET_KEY', 'flask-insecure-secret-key-change-in-production'))

# Enable CORS for Flask (restrict in production via env var)
FLASK_CORS_ORIGINS = os.environ.get('FLASK_CORS_ORIGINS', '*').split(',')
CORS(app, resources={r"/*": {"origins": FLASK_CORS_ORIGINS}})

# Initialize SocketIO with eventlet
SOCKETIO_CORS_ORIGINS = os.environ.get('SOCKETIO_CORS_ORIGINS', '*').split(',')
socketio = SocketIO(
    app,
    cors_allowed_origins=SOCKETIO_CORS_ORIGINS,
    async_mode='threading',
    ping_timeout=60,
    ping_interval=25,
    logger=os.environ.get('FLASK_DEBUG', 'False').lower() == 'true',
    engineio_logger=os.environ.get('FLASK_DEBUG', 'False').lower() == 'true',
)

# ============================================================================
# Logging
# ============================================================================

log_level = getattr(logging, os.environ.get('LOG_LEVEL', 'INFO').upper(), logging.INFO)
logging.basicConfig(
    level=log_level,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

# ============================================================================
# State Management
# ============================================================================

# Global state for tracking active rooms and users
# Structure: {room_id: {user_id: {'sid': socket_id, 'username': username, ...}}}
active_rooms = {}


class Room:
    """
    Represents an active video conference room.
    """
    def __init__(self, room_id, session_type='group'):
        self.room_id = room_id
        self.session_type = session_type
        self.peers = {}  # {user_id: {'sid': sid, 'username': username, ...}}
        self.created_at = datetime.utcnow()

    def add_peer(self, user_id, sid, username):
        """Add a peer to the room."""
        self.peers[user_id] = {
            'sid': sid,
            'username': username,
            'joined_at': datetime.utcnow()
        }
        logger.info(f"Peer {username} (ID: {user_id}) added to room {self.room_id}")

    def remove_peer(self, user_id):
        """Remove a peer from the room."""
        if user_id in self.peers:
            username = self.peers[user_id]['username']
            del self.peers[user_id]
            logger.info(f"Peer {username} (ID: {user_id}) removed from room {self.room_id}")

    def get_peers(self):
        """Get list of all peers in the room."""
        return list(self.peers.keys())

    def is_empty(self):
        """Check if room has no peers."""
        return len(self.peers) == 0

    def get_peer_count(self):
        """Get number of peers in the room."""
        return len(self.peers)


# ============================================================================
# Token Generation and Verification
# ============================================================================

def generate_verification_token():
    """Generate a verification token for Django communication."""
    token = hashlib.sha256(SHARED_SECRET.encode()).hexdigest()
    return token


def verify_token(token):
    """Verify the token from request."""
    expected_token = generate_verification_token()
    import hmac
    return hmac.compare_digest(token, expected_token)


# ============================================================================
# Decorators
# ============================================================================

def token_required(f):
    """Decorator to verify token in requests."""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        data = request.get_json()
        token = data.get('token') if data else None

        if not token or not verify_token(token):
            return jsonify({'error': 'Invalid or missing token'}), 401

        return f(*args, **kwargs)
    return decorated_function


# ============================================================================
# Helper Functions
# ============================================================================

def verify_user_with_django(user_id, room_id):
    """
    Verify user session with Django backend.

    Returns: (is_valid, is_banned, username)
    """
    try:
        token = generate_verification_token()
        payload = {
            'user_id': user_id,
            'room_id': room_id,
            'token': token
        }

        response = requests.post(
            DJANGO_VERIFY_ENDPOINT,
            json=payload,
            timeout=5
        )

        if response.status_code != 200:
            logger.warning(f"Django verification failed: {response.status_code}")
            return False, False, None

        data = response.json()
        is_valid = data.get('valid', False)
        is_banned = data.get('is_banned', False)
        username = data.get('username', 'Unknown')

        logger.info(
            f"User verification - ID: {user_id}, Valid: {is_valid}, "
            f"Banned: {is_banned}, Username: {username}"
        )

        return is_valid, is_banned, username

    except requests.RequestException as e:
        logger.error(f"Error verifying user with Django: {str(e)}")
        return False, False, None


def update_room_users_in_django(room_id, user_ids, action='set'):
    """
    Update the active users in a session on Django backend.
    """
    try:
        token = generate_verification_token()
        payload = {
            'room_id': room_id,
            'user_ids': user_ids,
            'action': action,
            'token': token
        }

        response = requests.post(
            DJANGO_UPDATE_ENDPOINT,
            json=payload,
            timeout=5
        )

        if response.status_code == 200:
            logger.info(f"Room users updated in Django: {room_id}")
            return True
        else:
            logger.warning(f"Django update failed: {response.status_code}")
            return False

    except requests.RequestException as e:
        logger.error(f"Error updating room users in Django: {str(e)}")
        return False


# ============================================================================
# SocketIO Event Handlers
# ============================================================================

@socketio.on('connect')
def handle_connect():
    """Handle client connection."""
    sid = request.sid
    logger.info(f"Client connected: {sid}")
    emit('connection_response', {'data': 'Connected to signaling server'})


@socketio.on('disconnect')
def handle_disconnect():
    """Handle client disconnection."""
    sid = request.sid
    logger.info(f"Client disconnected: {sid}")

    # Remove user from all rooms and notify others
    for room_id, room in list(active_rooms.items()):
        for user_id, peer_info in list(room.peers.items()):
            if peer_info['sid'] == sid:
                room.remove_peer(user_id)

                # Notify other peers
                emit_to_room(
                    room_id,
                    'peer_disconnected',
                    {'user_id': user_id, 'username': peer_info['username']},
                    skip_sid=sid
                )

                # Update Django
                update_room_users_in_django(
                    room_id,
                    room.get_peers()
                )

                # Clean up empty rooms
                if room.is_empty():
                    del active_rooms[room_id]
                    logger.info(f"Room {room_id} deleted (empty)")

                break


@socketio.on('join_room')
def handle_join_room(data):
    """
    Handle peer joining a video room.

    Expected data:
    {
        'user_id': <int>,
        'room_id': <string>,
        'username': <string>
    }
    """
    user_id = data.get('user_id')
    room_id = data.get('room_id')
    username = data.get('username', f'User_{user_id}')
    sid = request.sid

    logger.info(f"Join room request - User: {username} (ID: {user_id}), Room: {room_id}")

    # Verify user with Django
    is_valid, is_banned, django_username = verify_user_with_django(user_id, room_id)

    if is_banned:
        logger.warning(f"Banned user {username} (ID: {user_id}) attempted to join")
        emit('auth_failed', {
            'message': 'Your account has been banned',
            'reason': 'Banned by administrator'
        })
        return

    if not is_valid:
        logger.warning(f"Invalid user verification - Username: {username} (ID: {user_id})")
        emit('auth_failed', {
            'message': 'User verification failed',
            'reason': 'You do not meet the requirements to join this session'
        })
        return

    # Get or create room
    if room_id not in active_rooms:
        active_rooms[room_id] = Room(room_id, session_type=data.get('session_type', 'group'))

    room = active_rooms[room_id]

    # Add peer to room
    room.add_peer(user_id, sid, django_username)
    join_room(room_id)

    # Get list of existing peers
    existing_peers = [
        peer_id for peer_id in room.get_peers()
        if peer_id != user_id
    ]

    logger.info(f"User {django_username} joined room {room_id}. Existing peers: {existing_peers}")

    # Notify the joining user about existing peers
    emit('room_joined', {
        'user_id': user_id,
        'room_id': room_id,
        'username': django_username,
        'existing_peers': [
            {
                'user_id': peer_id,
                'username': room.peers[peer_id]['username']
            }
            for peer_id in existing_peers
        ],
        'room_peer_count': room.get_peer_count()
    })

    # Notify existing peers about the new user (for mesh setup)
    emit_to_room(
        room_id,
        'peer_joined',
        {
            'user_id': user_id,
            'username': django_username,
            'room_peer_count': room.get_peer_count()
        },
        skip_sid=sid
    )

    # Update Django backend
    update_room_users_in_django(room_id, room.get_peers())

    logger.info(f"Room {room_id} now has {room.get_peer_count()} peer(s)")


@socketio.on('webrtc_signal')
def handle_webrtc_signal(data):
    """
    Handle WebRTC signaling messages (offer, answer, candidate).

    Expected data:
    {
        'from_user_id': <int>,
        'to_user_id': <int>,
        'room_id': <string>,
        'type': 'offer' | 'answer' | 'candidate',
        'payload': {...}
    }
    """
    from_user_id = data.get('from_user_id')
    to_user_id = data.get('to_user_id')
    room_id = data.get('room_id')
    signal_type = data.get('type')
    payload = data.get('payload')

    logger.debug(
        f"WebRTC signal - Type: {signal_type}, From: {from_user_id}, "
        f"To: {to_user_id}, Room: {room_id}"
    )

    if room_id not in active_rooms:
        logger.warning(f"Room {room_id} not found")
        emit('signal_error', {'message': 'Room not found'})
        return

    room = active_rooms[room_id]

    if to_user_id not in room.peers:
        logger.warning(f"Target user {to_user_id} not in room {room_id}")
        emit('signal_error', {'message': f'Target user {to_user_id} not in room'})
        return

    # Get target peer's socket ID
    target_sid = room.peers[to_user_id]['sid']

    # Forward the signal to the target peer
    socketio.emit(
        'webrtc_signal',
        {
            'from_user_id': from_user_id,
            'type': signal_type,
            'payload': payload
        },
        room=target_sid
    )

    logger.debug(f"Signal forwarded to user {to_user_id} (SID: {target_sid})")


@socketio.on('get_room_peers')
def handle_get_room_peers(data):
    """
    Get list of all peers currently in a room.

    Expected data:
    {
        'room_id': <string>
    }
    """
    room_id = data.get('room_id')

    if room_id not in active_rooms:
        emit('room_peers', {'peers': []})
        return

    room = active_rooms[room_id]
    peers = [
        {
            'user_id': peer_id,
            'username': room.peers[peer_id]['username']
        }
        for peer_id in room.get_peers()
    ]

    emit('room_peers', {'peers': peers, 'room_id': room_id})


@socketio.on('end_room')
def handle_end_room(data):
    """
    End a video session and disconnect all peers.

    Expected data:
    {
        'room_id': <string>,
        'initiator_user_id': <int>
    }
    """
    room_id = data.get('room_id')
    logger.info(f"End room request - Room: {room_id}")

    if room_id in active_rooms:
        room = active_rooms[room_id]

        # Notify all peers about room ending
        emit_to_room(
            room_id,
            'room_ended',
            {'message': 'The room host has ended the session'}
        )

        # Delete the room
        del active_rooms[room_id]
        logger.info(f"Room {room_id} ended")

        # Update Django
        update_room_users_in_django(room_id, [], action='set')


# ============================================================================
# Helper Emission Functions
# ============================================================================

def emit_to_room(room_id, event, data, skip_sid=None):
    """
    Emit an event to all clients in a room.

    Args:
        room_id: The room to emit to
        event: Event name
        data: Data to emit
        skip_sid: Optional socket ID to skip
    """
    if skip_sid:
        socketio.emit(event, data, room=room_id, skip_sid=skip_sid)
    else:
        socketio.emit(event, data, room=room_id)


# ============================================================================
# REST API Endpoints
# ============================================================================

@app.route('/online-users', methods=['GET'])
def online_users():
    """Return list of currently online (in-room) user IDs."""
    online_ids = []
    online_details = []
    for room_id, room in active_rooms.items():
        for user_id, peer_info in room.peers.items():
            online_ids.append(user_id)
            online_details.append({
                'user_id': user_id,
                'username': peer_info['username'],
                'room_id': room_id,
                'joined_at': peer_info['joined_at'].isoformat() if hasattr(peer_info['joined_at'], 'isoformat') else str(peer_info['joined_at'])
            })

    return jsonify({
        'status': 'success',
        'online_count': len(online_ids),
        'online_user_ids': online_ids,
        'online_users': online_details
    })

@app.route('/health', methods=['GET'])
def health_check():
    """Health check endpoint."""
    return jsonify({
        'status': 'healthy',
        'timestamp': datetime.utcnow().isoformat(),
        'active_rooms': len(active_rooms),
        'total_peers': sum(room.get_peer_count() for room in active_rooms.values())
    })


@app.route('/stats', methods=['GET'])
def stats():
    """Get server statistics."""
    room_stats = []
    for room_id, room in active_rooms.items():
        room_stats.append({
            'room_id': room_id,
            'session_type': room.session_type,
            'peer_count': room.get_peer_count(),
            'peers': [
                {'user_id': uid, 'username': peer['username']}
                for uid, peer in room.peers.items()
            ],
            'duration_seconds': (datetime.utcnow() - room.created_at).total_seconds()
        })

    return jsonify({
        'status': 'success',
        'timestamp': datetime.utcnow().isoformat(),
        'active_rooms_count': len(active_rooms),
        'total_peers': sum(room.get_peer_count() for room in active_rooms.values()),
        'rooms': room_stats
    })


@app.route('/room/<room_id>/end', methods=['POST'])
@token_required
def admin_end_room(room_id):
    """
    Admin endpoint to end a room (requires token verification).
    """
    logger.info(f"Admin end room request - Room: {room_id}")

    if room_id in active_rooms:
        room = active_rooms[room_id]

        # Notify all peers
        emit_to_room(
            room_id,
            'room_ended',
            {'message': 'An administrator has ended this session'}
        )

        # Delete the room
        del active_rooms[room_id]

        return jsonify({
            'status': 'success',
            'message': f'Room {room_id} ended by administrator'
        })
    else:
        return jsonify({
            'status': 'error',
            'message': 'Room not found'
        }), 404


# ============================================================================
# Admin Configuration
# ============================================================================

ADMIN_USERNAME = os.environ.get('ADMIN_USERNAME', 'admin')
ADMIN_PASSWORD = os.environ.get('ADMIN_PASSWORD', 'changeme')
ADMIN_API_TOKEN = generate_verification_token()


# ============================================================================
# Admin Decorators
# ============================================================================

def admin_session_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not session.get('admin_logged_in'):
            return redirect(url_for('admin_login'))
        return f(*args, **kwargs)
    return decorated_function


def admin_api_token_required(f):
    """Verify that the incoming request has a valid shared-secret token."""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        data = request.get_json(silent=True) or {}
        token = data.get('token') or request.headers.get('X-Auth-Token')
        if not token or not verify_token(token):
            return jsonify({'status': 'error', 'message': 'Invalid token'}), 401
        return f(*args, **kwargs)
    return decorated_function


# ============================================================================
# Admin Helper
# ============================================================================

def call_django_admin_api(endpoint, method='GET', data=None):
    """Call a Django admin API endpoint with the shared-secret token."""
    url = f'{DJANGO_BASE_URL}{endpoint}'
    headers = {'X-Auth-Token': ADMIN_API_TOKEN}
    try:
        if method == 'GET':
            resp = requests.get(url, headers=headers, params=data, timeout=5)
        else:
            resp = requests.post(url, json=data, headers=headers, timeout=5)
        if resp.status_code == 200:
            return resp.json()
        logger.warning(f"Django admin API error {resp.status_code}: {url}")
        return None
    except requests.RequestException as e:
        logger.error(f"Django admin API call failed: {e}")
        return None


# ============================================================================
# Admin Routes
# ============================================================================

@app.route('/admin/', methods=['GET'])
@app.route('/admin/dashboard/', methods=['GET'])
@admin_session_required
def admin_dashboard():
    stats_data = call_django_admin_api('/video/api/admin/sessions/')
    users_data = call_django_admin_api('/video/api/admin/users/')
    sessions = (stats_data or {}).get('sessions', [])
    users = (users_data or {}).get('users', [])
    active_sessions = [s for s in sessions if s['is_active']]
    banned_users = [u for u in users if u['is_banned']]
    online_users = [u for u in users if u['is_online']]

    return render_template_string('''<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Admin Dashboard - Video Conference</title>
<style>
*{margin:0;padding:0;box-sizing:border-box}
body{font-family:'Segoe UI',sans-serif;background:#f5f6fa;min-height:100vh}
.nav{background:#1a1a2e;color:white;padding:15px 30px;display:flex;justify-content:space-between;align-items:center}
.nav h1{font-size:20px}
.nav a{color:#ccc;text-decoration:none;margin-left:20px;font-size:14px}
.nav a:hover{color:white}
.container{max-width:1200px;margin:0 auto;padding:30px}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:20px;margin-bottom:30px}
.card{background:white;border-radius:10px;padding:25px;box-shadow:0 4px 12px rgba(0,0,0,0.08)}
.card .number{font-size:32px;font-weight:bold;color:#1a1a2e}
.card .label{font-size:14px;color:#888;margin-top:5px}
.card.green{border-left:4px solid #4CAF50}
.card.blue{border-left:4px solid #2196F3}
.card.orange{border-left:4px solid #FF9800}
.card.red{border-left:4px solid #f44336}
.quick-links{display:flex;gap:15px;flex-wrap:wrap}
.quick-links a{padding:12px 24px;background:#1a1a2e;color:white;text-decoration:none;border-radius:5px;font-size:14px;font-weight:500}
.quick-links a:hover{background:#16213e}
</style>
</head>
<body>
<div class="nav">
<h1>Video Conference Admin</h1>
<div>
<a href="/admin/dashboard/">Dashboard</a>
<a href="/admin/users/">Users</a>
<a href="/admin/sessions/">Sessions</a>
<a href="/admin/logout/">Logout</a>
</div>
</div>
<div class="container">
<div class="cards">
<div class="card blue"><div class="number">{{ total_users }}</div><div class="label">Registered Users</div></div>
<div class="card green"><div class="number">{{ online_count }}</div><div class="label">Online Now</div></div>
<div class="card orange"><div class="number">{{ active_rooms }}</div><div class="label">Active Rooms</div></div>
<div class="card red"><div class="number">{{ banned_count }}</div><div class="label">Banned Users</div></div>
</div>
<h2 style="margin-bottom:15px;color:#333;font-size:18px">Quick Actions</h2>
<div class="quick-links">
<a href="/admin/users/">Manage Users</a>
<a href="/admin/sessions/">View Sessions</a>
</div>
</div>
</body>
</html>''', total_users=len(users), online_count=len(online_users),
           active_rooms=len(active_sessions), banned_count=len(banned_users))


@app.route('/admin/login/', methods=['GET', 'POST'])
def admin_login():
    error = None
    if request.method == 'POST':
        username = request.form.get('username', '')
        password = request.form.get('password', '')
        if username == ADMIN_USERNAME and password == ADMIN_PASSWORD:
            session['admin_logged_in'] = True
            return redirect(url_for('admin_dashboard'))
        error = 'Invalid admin credentials'
    return render_template_string('''<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Admin Login - Video Conference</title>
<style>
*{margin:0;padding:0;box-sizing:border-box}
body{font-family:'Segoe UI',sans-serif;background:#1a1a2e;min-height:100vh;display:flex;align-items:center;justify-content:center}
.container{background:white;border-radius:10px;padding:40px;max-width:400px;width:100%;box-shadow:0 20px 60px rgba(0,0,0,0.3)}
h1{color:#333;margin-bottom:10px;font-size:24px}
p{color:#888;margin-bottom:25px;font-size:14px}
label{display:block;margin-bottom:8px;color:#333;font-weight:500;font-size:14px}
input{width:100%;padding:12px;border:1px solid #ddd;border-radius:5px;margin-bottom:20px;font-size:14px}
input:focus{outline:none;border-color:#1a1a2e}
button{width:100%;padding:14px;background:#1a1a2e;color:white;border:none;border-radius:5px;font-size:16px;font-weight:bold;cursor:pointer}
button:hover{background:#16213e}
.error{background:#f8d7da;color:#721c24;padding:12px;border-radius:5px;margin-bottom:20px;font-size:14px}
</style>
</head>
<body>
<div class="container">
<h1>Admin Login</h1>
<p>Authorized personnel only</p>
{% if error %}<div class="error">{{ error }}</div>{% endif %}
<form method="post">
<label for="username">Username</label>
<input type="text" id="username" name="username" placeholder="Admin username" required>
<label for="password">Password</label>
<input type="password" id="password" name="password" placeholder="Admin password" required>
<button type="submit">Sign In</button>
</form>
</div>
</body>
</html>''', error=error)


@app.route('/admin/logout/', methods=['GET'])
def admin_logout():
    session.pop('admin_logged_in', None)
    return redirect(url_for('admin_login'))


@app.route('/admin/users/', methods=['GET'])
@admin_session_required
def admin_users_page():
    data = call_django_admin_api('/video/api/admin/users/')
    users = (data or {}).get('users', [])
    return render_template_string('''<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>User Management - Admin</title>
<style>
*{margin:0;padding:0;box-sizing:border-box}
body{font-family:'Segoe UI',sans-serif;background:#f5f6fa;min-height:100vh}
.nav{background:#1a1a2e;color:white;padding:15px 30px;display:flex;justify-content:space-between;align-items:center}
.nav h1{font-size:20px}
.nav a{color:#ccc;text-decoration:none;margin-left:20px;font-size:14px}
.nav a:hover{color:white}
.container{max-width:1200px;margin:0 auto;padding:30px}
table{width:100%;background:white;border-radius:10px;overflow:hidden;box-shadow:0 4px 12px rgba(0,0,0,0.08)}
th,td{padding:12px 16px;text-align:left;font-size:14px}
th{background:#1a1a2e;color:white;font-weight:500}
tr:nth-child(even){background:#f9f9f9}
tr:hover{background:#f0f4ff}
.badge{display:inline-block;padding:3px 8px;border-radius:12px;font-size:11px;font-weight:bold}
.badge.online{background:#e8f5e9;color:#2e7d32}
.badge.offline{background:#f5f5f5;color:#888}
.badge.banned{background:#ffebee;color:#c62828}
.badge.active{background:#e8f5e9;color:#2e7d32}
.badge.verified{background:#e3f2fd;color:#1565c0}
.btn{padding:6px 14px;border:none;border-radius:4px;cursor:pointer;font-size:12px;font-weight:bold}
.btn.ban{background:#f44336;color:white}
.btn.unban{background:#4CAF50;color:white}
.btn.ban:hover{background:#da190b}
.btn.unban:hover{background:#45a049}
.search-bar{width:100%;padding:12px;border:2px solid #e0e0e0;border-radius:8px;font-size:14px;margin-bottom:20px}
.search-bar:focus{outline:none;border-color:#1a1a2e}
.stats{color:#888;font-size:13px;margin-bottom:15px}
</style>
<script>
async function banUser(userId, username) {
    const reason = prompt('Enter ban reason for ' + username + ':');
    if (reason === null) return;
    try {
        const resp = await fetch('/admin/users/' + userId + '/ban/', {
            method: 'POST',
            headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({reason: reason || 'Banned by administrator'})
        });
        const data = await resp.json();
        if (data.status === 'success') {
            location.reload();
        } else {
            alert('Error: ' + data.message);
        }
    } catch(e) {
        alert('Request failed');
    }
}
async function unbanUser(userId, username) {
    if (!confirm('Unban ' + username + '?')) return;
    try {
        const resp = await fetch('/admin/users/' + userId + '/unban/', {method: 'POST'});
        const data = await resp.json();
        if (data.status === 'success') {
            location.reload();
        } else {
            alert('Error: ' + data.message);
        }
    } catch(e) {
        alert('Request failed');
    }
}
function filterUsers() {
    const q = document.getElementById('search').value.toLowerCase();
    document.querySelectorAll('tbody tr').forEach(row => {
        row.style.display = row.textContent.toLowerCase().includes(q) ? '' : 'none';
    });
}
</script>
</head>
<body>
<div class="nav">
<h1>User Management</h1>
<div>
<a href="/admin/dashboard/">Dashboard</a>
<a href="/admin/sessions/">Sessions</a>
<a href="/admin/logout/">Logout</a>
</div>
</div>
<div class="container">
<input type="text" id="search" class="search-bar" placeholder="Search by username or email..." oninput="filterUsers()">
<p class="stats">{{ users|length }} users ({{ online }} online, {{ banned }} banned)</p>
<table>
<thead><tr><th>ID</th><th>Username</th><th>Email</th><th>Age</th><th>Status</th><th>Online</th><th>Actions</th></tr></thead>
<tbody>
{% for u in users %}
<tr>
<td>{{ u.id }}</td>
<td>{{ u.username }}</td>
<td>{{ u.email }}</td>
<td>{{ u.age if u.age else 'N/A' }}</td>
<td>{% if u.is_banned %}<span class="badge banned">Banned</span>{% else %}<span class="badge active">Active</span>{% endif %}</td>
<td>{% if u.is_online %}<span class="badge online">Online</span>{% else %}<span class="badge offline">Offline</span>{% endif %}</td>
<td>
{% if u.is_banned %}
<button class="btn unban" onclick="unbanUser({{ u.id }}, '{{ u.username }}')">Unban</button>
{% else %}
<button class="btn ban" onclick="banUser({{ u.id }}, '{{ u.username }}')">Ban</button>
{% endif %}
</td>
</tr>
{% endfor %}
</tbody>
</table>
</div>
</body>
</html>''', users=users,
           online=sum(1 for u in users if u['is_online']),
           banned=sum(1 for u in users if u['is_banned']))


@app.route('/admin/users/<int:user_id>/ban/', methods=['POST'])
@admin_session_required
def admin_ban_user_route(user_id):
    data = request.get_json(silent=True) or {}
    result = call_django_admin_api(
        f'/video/api/admin/users/{user_id}/ban/',
        method='POST',
        data={'reason': data.get('reason', 'Banned by administrator')}
    )
    if result:
        return jsonify(result)
    return jsonify({'status': 'error', 'message': 'Failed to ban user'}), 500


@app.route('/admin/users/<int:user_id>/unban/', methods=['POST'])
@admin_session_required
def admin_unban_user_route(user_id):
    result = call_django_admin_api(
        f'/video/api/admin/users/{user_id}/unban/',
        method='POST'
    )
    if result:
        return jsonify(result)
    return jsonify({'status': 'error', 'message': 'Failed to unban user'}), 500


@app.route('/admin/sessions/', methods=['GET'])
@admin_session_required
def admin_sessions_page():
    data = call_django_admin_api('/video/api/admin/sessions/')
    sessions = (data or {}).get('sessions', [])

    def format_duration(minutes):
        if minutes is None:
            return '-'
        hrs = int(minutes // 60)
        mins = int(minutes % 60)
        if hrs > 0:
            return f'{hrs}h {mins}m'
        return f'{mins}m'

    return render_template_string('''<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Session Management - Admin</title>
<style>
*{margin:0;padding:0;box-sizing:border-box}
body{font-family:'Segoe UI',sans-serif;background:#f5f6fa;min-height:100vh}
.nav{background:#1a1a2e;color:white;padding:15px 30px;display:flex;justify-content:space-between;align-items:center}
.nav h1{font-size:20px}
.nav a{color:#ccc;text-decoration:none;margin-left:20px;font-size:14px}
.nav a:hover{color:white}
.container{max-width:1200px;margin:0 auto;padding:30px}
table{width:100%;background:white;border-radius:10px;overflow:hidden;box-shadow:0 4px 12px rgba(0,0,0,0.08)}
th,td{padding:12px 16px;text-align:left;font-size:14px}
th{background:#1a1a2e;color:white;font-weight:500}
tr:nth-child(even){background:#f9f9f9}
tr:hover{background:#f0f4ff}
.badge{display:inline-block;padding:3px 8px;border-radius:12px;font-size:11px;font-weight:bold}
.badge.live{background:#ffebee;color:#c62828;animation:pulse 2s infinite}
.badge.ended{background:#f5f5f5;color:#888}
@keyframes pulse{0%,100%{opacity:1}50%{opacity:0.6}}
.badge.type1v1{background:#e3f2fd;color:#1565c0}
.badge.typegroup{background:#f3e5f5;color:#7b1fa2}
.btn{padding:6px 14px;border:none;border-radius:4px;cursor:pointer;font-size:12px;font-weight:bold;text-decoration:none;display:inline-block}
.btn.monitor{background:#2196F3;color:white}
.btn.end{background:#f44336;color:white}
.btn.monitor:hover{background:#1976D2}
.btn.end:hover{background:#da190b}
.stats{color:#888;font-size:13px;margin-bottom:15px}
</style>
<script>
function endSession(roomId) {
    if (!confirm('End session ' + roomId + ' for all participants?')) return;
    if (!confirm('This cannot be undone. All participants will be disconnected.')) return;
    fetch('/admin/sessions/' + encodeURIComponent(roomId) + '/end/', {method: 'POST'})
        .then(r => r.json())
        .then(d => { if(d.status==='success') location.reload(); else alert('Error: '+d.message); })
        .catch(e => alert('Request failed'));
}
</script>
</head>
<body>
<div class="nav">
<h1>Session Management</h1>
<div>
<a href="/admin/dashboard/">Dashboard</a>
<a href="/admin/users/">Users</a>
<a href="/admin/logout/">Logout</a>
</div>
</div>
<div class="container">
<p class="stats">{{ sessions|length }} sessions total ({{ active }} active)</p>
<table>
<thead><tr><th>Room ID</th><th>Type</th><th>Status</th><th>Users</th><th>Duration</th><th>Actions</th></tr></thead>
<tbody>
{% for s in sessions %}
<tr>
<td><strong>{{ s.room_id }}</strong></td>
<td>{% if s.session_type == '1v1' %}<span class="badge type1v1">1v1</span>{% else %}<span class="badge typegroup">Group</span>{% endif %}</td>
<td>{% if s.is_active %}<span class="badge live">LIVE</span>{% else %}<span class="badge ended">Ended</span>{% endif %}</td>
<td>{{ s.user_count }} ({{ s.live_peer_count }} live)</td>
<td>{{ format_duration(s.duration_minutes) }}</td>
<td>
{% if s.is_active %}
<a class="btn monitor" href="/admin/monitor/{{ s.room_id }}/">Monitor</a>
<button class="btn end" onclick="endSession('{{ s.room_id }}')">End</button>
{% else %}&mdash;{% endif %}
</td>
</tr>
{% endfor %}
</tbody>
</table>
</div>
</body>
</html>''', sessions=sessions,
           active=sum(1 for s in sessions if s['is_active']),
           format_duration=format_duration)


@app.route('/admin/sessions/<room_id>/end/', methods=['POST'])
@admin_session_required
def admin_end_session_route(room_id):
    result = call_django_admin_api(
        f'/video/api/admin/sessions/{room_id}/end/',
        method='POST'
    )
    if result:
        return jsonify(result)
    return jsonify({'status': 'error', 'message': 'Failed to end session'}), 500


@app.route('/admin/monitor/<room_id>/', methods=['GET'])
@admin_session_required
def admin_monitor(room_id):
    # Fetch session details from Django
    data = call_django_admin_api('/video/api/admin/sessions/')
    session_info = None
    if data:
        for s in data.get('sessions', []):
            if s['room_id'] == room_id:
                session_info = s
                break

    session_type = (session_info or {}).get('session_type', 'group')
    # Use the origin where the page is loaded (works with both ngrok and local dev via proxy)
    socket_url = ""

    return render_template_string('''<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Silent Monitor - {{ room_id }}</title>
<style>
*{margin:0;padding:0;box-sizing:border-box}
body{font-family:'Segoe UI',sans-serif;background:linear-gradient(135deg,#667eea 0%,#764ba2 100%);min-height:100vh;padding:20px}
.container{max-width:1400px;margin:0 auto}
.header{display:flex;justify-content:space-between;align-items:center;color:white;margin-bottom:20px;padding:20px;background:rgba(139,0,0,0.7);border-radius:10px;flex-wrap:wrap;gap:20px;border:3px solid #ff4444}
.header h1{flex:1;min-width:200px}
.admin-badge{background:#ff4444;color:white;padding:10px 20px;border-radius:5px;font-weight:bold;animation:blink 1.5s infinite}
@keyframes blink{0%,49%,100%{opacity:1}50%,99%{opacity:0.7}}
.header-info{display:flex;gap:20px;flex-wrap:wrap}
.info-item{background:rgba(255,255,255,0.1);padding:10px 15px;border-radius:5px;display:flex;align-items:center;gap:8px;font-size:14px}
.video-container{display:grid;grid-template-columns:repeat(auto-fit,minmax(300px,1fr));gap:15px;margin-bottom:20px;min-height:400px}
.video-wrapper{position:relative;background:#000;border-radius:10px;overflow:hidden;box-shadow:0 8px 16px rgba(0,0,0,0.3);display:flex;align-items:center;justify-content:center;aspect-ratio:16/9}
video{width:100%;height:100%;object-fit:cover}
.video-label{position:absolute;top:10px;left:10px;background:rgba(0,0,0,0.8);color:white;padding:8px 12px;border-radius:5px;font-size:12px;font-weight:bold;z-index:10;display:flex;align-items:center;gap:6px}
.status-badge{width:8px;height:8px;border-radius:50%;background:#4CAF50;animation:pulse 2s infinite}
@keyframes pulse{0%,100%{opacity:1}50%{opacity:0.5}}
.controls{display:flex;justify-content:center;gap:15px;flex-wrap:wrap;padding:20px;background:rgba(139,0,0,0.3);border-radius:10px;margin-bottom:20px}
button{padding:12px 24px;border:2px solid #ff4444;border-radius:5px;font-size:14px;font-weight:bold;cursor:pointer;background:rgba(255,68,68,0.2);color:white;min-width:120px}
button:hover{background:rgba(255,68,68,0.4);transform:translateY(-2px)}
.status-panel{background:rgba(139,0,0,0.3);color:white;padding:15px;border-radius:10px;display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:15px;margin-bottom:20px}
.status-item{background:rgba(255,255,255,0.1);padding:12px;border-radius:5px;text-align:center}
.status-label{font-size:12px;opacity:0.8;margin-bottom:5px}
.status-value{font-size:18px;font-weight:bold}
.monitoring-info{background:rgba(255,255,255,0.1);color:white;padding:15px;border-radius:10px;border-left:4px solid #ff4444;margin-bottom:20px}
.monitoring-info h3{margin-bottom:10px;color:#ffaaaa;font-size:16px}
.monitoring-info ul{list-style:none;margin-left:20px}
.monitoring-info li{margin:5px 0;font-size:14px}
.monitoring-info li:before{content:"-> ";color:#ff4444;font-weight:bold}
.error{background:#f44336;color:white;padding:15px;border-radius:5px;margin-bottom:15px;display:none}
.error.show{display:block}
@media(max-width:768px){.video-container{grid-template-columns:1fr}.header{flex-direction:column;text-align:center}}
</style>
</head>
<body>
<div class="container">
<div class="header">
<h1>ADMIN SILENT MONITOR</h1>
<div class="admin-badge">Hidden Observer Mode</div>
<div class="header-info">
<div class="info-item"><span>Room:</span> <strong id="roomId">{{ room_id }}</strong></div>
<div class="info-item"><span>Peers:</span> <strong id="peerCount">0</strong></div>
</div>
</div>
<div class="monitoring-info">
<h3>Silent Monitoring Active</h3>
<ul>
<li>Your video and audio are completely disabled</li>
<li>You are viewing this session as a hidden observer</li>
<li>Other participants cannot see or hear you</li>
<li>Use "End Session" button below if necessary</li>
</ul>
</div>
<div id="errorBox" class="error"></div>
<div class="status-panel">
<div class="status-item"><div class="status-label">Connection Status</div><div class="status-value" id="connectionStatus">Connecting...</div></div>
<div class="status-item"><div class="status-label">Monitoring Since</div><div class="status-value" id="monitoringTime">--:--:--</div></div>
<div class="status-item"><div class="status-label">Active Participants</div><div class="status-value" id="participantCount">0</div></div>
</div>
<div class="controls">
<button onclick="refreshPeerList()">Refresh Peers</button>
<button onclick="endSession()" style="background:rgba(255,68,68,0.6);">End Session</button>
<button onclick="window.location.href='/admin/sessions/'">Back</button>
</div>
<div class="video-container" id="videoGrid"></div>
</div>
<script>
window.USER_ID = {{ user_id }};
window.USERNAME = '{{ username|safe }}';
window.SOCKET_SERVER_URL = window.location.origin;
window.IS_ADMIN = true;
window.ROOM_SESSION_TYPE = '{{ session_type }}';
</script>
<script src="https://cdn.socket.io/4.5.4/socket.io.min.js"></script>
<script src="/static/webrtc.js"></script>
<script>
let monitoringStartTime = null;
function refreshPeerList(){if(window.socket){window.socket.emit('get_room_peers',{room_id:window.roomState.roomId})}}
function endSession(){
    if(!confirm('End this session for all participants?'))return;
    if(!confirm('This cannot be undone.'))return;
    fetch('/admin/sessions/{{ room_id }}/end/',{method:'POST'})
        .then(function(r){return r.json()})
        .then(function(d){if(d.status==='success'){window.location.href='/admin/sessions/'}})
        .catch(function(){alert('Request failed')});
}
setInterval(function(){
    if(!monitoringStartTime)monitoringStartTime=new Date();
    var diff=Math.floor((new Date()-monitoringStartTime)/1000);
    var h=Math.floor(diff/3600),m=Math.floor((diff%3600)/60),s=diff%60;
    var el=document.getElementById('monitoringTime');
    if(el)el.textContent=String(h).padStart(2,'0')+':'+String(m).padStart(2,'0')+':'+String(s).padStart(2,'0');
},1000);
</script>
</body>
</html>''',
        room_id=room_id, user_id=-1,
        username='Administrator (Silent)',
        socket_url=socket_url,
        session_type=session_type)


# ============================================================================
# Internal Admin Endpoints (called by Django to notify Flask)
# ============================================================================

@app.route('/admin/kick-user', methods=['POST'])
@admin_api_token_required
def admin_kick_user():
    """Disconnect a banned user from all signaling rooms. Called by Django."""
    data = request.get_json(silent=True) or {}
    user_id = data.get('user_id')
    if not user_id:
        return jsonify({'status': 'error', 'message': 'user_id required'}), 400

    kicked = 0
    for room_id, room in list(active_rooms.items()):
        if user_id in room.peers:
            sid = room.peers[user_id]['sid']
            socketio.emit('room_ended',
                {'message': 'Your account has been banned by an administrator'},
                room=sid)
            room.remove_peer(user_id)
            emit_to_room(room_id, 'peer_disconnected',
                {'user_id': user_id, 'username': room.peers[user_id]['username'] if user_id in room.peers else 'Unknown'},
                skip_sid=sid)
            if room.is_empty():
                del active_rooms[room_id]
            kicked += 1

    return jsonify({'status': 'success', 'kicked_from_rooms': kicked})


@app.route('/admin/end-room', methods=['POST'])
@admin_api_token_required
def admin_end_room_internal():
    """End a room in Flask signaling. Called by Django when admin ends a session."""
    data = request.get_json(silent=True) or {}
    room_id = data.get('room_id')
    if not room_id:
        return jsonify({'status': 'error', 'message': 'room_id required'}), 400

    if room_id in active_rooms:
        emit_to_room(room_id, 'room_ended',
            {'message': 'An administrator has ended this session'})
        del active_rooms[room_id]
        return jsonify({'status': 'success', 'message': f'Room {room_id} ended'})
    return jsonify({'status': 'success', 'message': 'Room not active'})


# ============================================================================
# Error Handlers
# ============================================================================

@app.errorhandler(404)
def not_found(error):
    """Handle 404 errors."""
    return jsonify({'error': 'Not found'}), 404


@app.errorhandler(500)
def internal_error(error):
    """Handle 500 errors."""
    logger.error(f"Internal server error: {str(error)}")
    return jsonify({'error': 'Internal server error'}), 500


# ============================================================================
# Main
# ============================================================================

if __name__ == '__main__':
    port = int(os.environ.get('PORT', 5000))
    debug = os.environ.get('DEBUG', 'True').lower() == 'true'

    logger.info(f"Starting Flask-SocketIO server on port {port}")
    logger.info(f"Django base URL: {DJANGO_BASE_URL}")
    logger.info(f"Debug mode: {debug}")

    socketio.run(
        app,
        host='0.0.0.0',
        port=port,
        debug=debug,
        use_reloader=debug,
        log_output=True
    )
