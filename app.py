from flask import Flask, render_template, request, redirect, url_for, session, flash, g
import sqlite3
import re
from werkzeug.security import generate_password_hash, check_password_hash
from datetime import datetime
import os
from werkzeug.utils import secure_filename

app = Flask(__name__)
app.secret_key = 'your-very-secure-secret-key-change-it' # Use a strong, random secret key

# --- NEW: Configuration for file uploads ---
UPLOAD_FOLDER = 'static/uploads'
app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER
DATABASE = 'searchix.db'

# Create upload folder if it doesn't exist
os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)

# --- Database Connection and Setup ---
def get_db():
    db = getattr(g, '_database', None)
    if db is None:
        db = g._database = sqlite3.connect(DATABASE)
        db.execute("PRAGMA foreign_keys = ON") # Enforce foreign key constraints, important for CASCADE
        db.row_factory = sqlite3.Row
    return db

@app.teardown_appcontext
def close_connection(exception):
    db = getattr(g, '_database', None)
    if db is not None:
        db.close()

def init_db():
    with app.app_context():
        db = get_db()
        cursor = db.cursor()
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                age INTEGER NOT NULL,
                email TEXT UNIQUE NOT NULL,
                contact TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                aadhaar TEXT UNIQUE NOT NULL,
                dob TEXT NOT NULL,
                blood_group TEXT NOT NULL,
                city TEXT NOT NULL,
                state TEXT NOT NULL,
                pincode TEXT NOT NULL
            );
        """)
        
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS reports (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                person_name TEXT NOT NULL,
                person_age INTEGER NOT NULL,
                person_gender TEXT NOT NULL,
                height TEXT,
                weight TEXT,
                hair_color TEXT,
                eye_color TEXT,
                skin_color TEXT,
                birthmarks TEXT,
                last_seen_date TEXT,
                last_seen_time TEXT,
                last_seen_location TEXT,
                clothing TEXT,
                other_details TEXT,
                report_type TEXT NOT NULL,
                report_timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY(user_id) REFERENCES users(id)
            );
        """)
        
        # --- NEW: Table for report images ---
        # `ON DELETE CASCADE` will automatically delete image records when a report is deleted
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS report_images (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                report_id INTEGER NOT NULL,
                filename TEXT NOT NULL,
                FOREIGN KEY(report_id) REFERENCES reports(id) ON DELETE CASCADE
            );
        """)
        db.commit()
        print("Database initialized successfully.")

init_db()

@app.route('/')
def home():
    if 'loggedin' in session:
        return redirect(url_for('dashboard'))
    return render_template('login.html')

@app.route('/signup', methods=['GET', 'POST'])
def signup():
    # ... (existing code is unchanged)
    if request.method == 'POST':
        name = request.form['name']
        age = request.form['age']
        email = request.form['email']
        contact = request.form['contact']
        password = request.form['password']
        aadhaar = request.form['aadhaar']
        dob = request.form['dob']
        blood_group = request.form['blood_group']
        city = request.form['city']
        state = request.form['state']
        pincode = request.form['pincode']

        db = get_db()
        if db.execute('SELECT id FROM users WHERE email = ?', (email,)).fetchone() is not None:
            flash('This email address is already registered.', 'error')
            return render_template('signup.html')

        password_hash = generate_password_hash(password)
        db.execute(
            'INSERT INTO users (name, age, email, contact, password_hash, aadhaar, dob, blood_group, city, state, pincode) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
            (name, age, email, contact, password_hash, aadhaar, dob, blood_group, city, state, pincode)
        )
        db.commit()

        flash('You have successfully signed up! Please log in.', 'success')
        return redirect(url_for('login'))
        
    return render_template('signup.html')

@app.route('/login', methods=['GET', 'POST'])
def login():
    # ... (existing code is unchanged)
    if request.method == 'POST':
        identifier = request.form['identifier']
        password = request.form['password']
        db = get_db()
        user = db.execute(
            'SELECT * FROM users WHERE email = ? OR contact = ?', (identifier, identifier)
        ).fetchone()

        if user and check_password_hash(user['password_hash'], password):
            session['loggedin'] = True
            session['user_id'] = user['id']
            session['user_name'] = user['name']
            return redirect(url_for('dashboard'))
        else:
            flash('Incorrect email/phone or password!', 'error')
            return redirect(url_for('login'))

    return render_template('login.html')

@app.route('/dashboard')
def dashboard():
    if 'loggedin' in session:
        db = get_db()
        user_data = db.execute('SELECT * FROM users WHERE id = ?', (session['user_id'],)).fetchone()
        return render_template('dashboard.html', user=user_data)
    return redirect(url_for('login'))


# --- MODIFIED: Handles multiple file uploads and redirects to dashboard ---
@app.route('/submit_report', methods=['POST'])
def submit_report():
    if 'loggedin' not in session:
        return redirect(url_for('login'))
        
    # Get form data
    user_id = session['user_id']
    person_name = request.form['person_name']
    person_age = request.form['person_age']
    person_gender = request.form['person_gender']
    report_type = request.form['report_type']
    # Using .get() for optional fields
    height = request.form.get('height')
    weight = request.form.get('weight')
    hair_color = request.form.get('hair_color')
    eye_color = request.form.get('eye_color')
    skin_color = request.form.get('skin_color')
    birthmarks = request.form.get('birthmarks')
    last_seen_date = request.form.get('last_seen_date')
    last_seen_time = request.form.get('last_seen_time')
    last_seen_location = request.form.get('last_seen_location')
    clothing = request.form.get('clothing')
    other_details = request.form.get('other_details')
    
    db = get_db()
    cursor = db.cursor()
    cursor.execute("""
        INSERT INTO reports (user_id, person_name, person_age, person_gender, height, weight, hair_color, eye_color, skin_color, birthmarks, last_seen_date, last_seen_time, last_seen_location, clothing, other_details, report_type)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (user_id, person_name, person_age, person_gender, height, weight, hair_color, eye_color, skin_color, birthmarks, last_seen_date, last_seen_time, last_seen_location, clothing, other_details, report_type))
    
    # Get the ID of the just-inserted report to link images
    report_id = cursor.lastrowid
    
    # Handle multiple file uploads
    uploaded_files = request.files.getlist("files")
    for file in uploaded_files:
        if file and file.filename != '':
            filename = secure_filename(file.filename)
            # You might want a more robust unique filename generator here
            file_path = os.path.join(app.config['UPLOAD_FOLDER'], filename)
            file.save(file_path)
            # Save the filename to the database
            cursor.execute("INSERT INTO report_images (report_id, filename) VALUES (?, ?)", (report_id, filename))

    db.commit()
    
    flash('Report submitted successfully!', 'success')
    # MODIFIED: Redirect back to the dashboard page as requested
    return redirect(url_for('dashboard'))

# --- MODIFIED: Added filtering, search, sorting and image fetching ---
@app.route('/list')
def list_page():
    if 'loggedin' in session:
        db = get_db()
        user_data = db.execute('SELECT * FROM users WHERE id = ?', (session['user_id'],)).fetchone()
        
        # Get filter/search/sort parameters from URL
        search_query_val = request.args.get('q', '').strip()
        report_type_filter_val = request.args.get('report_type', '')
        sort_by = request.args.get('sort', 'date_desc')

        # Base query
        query = 'SELECT r.*, u.name as reporter_name FROM reports r JOIN users u ON r.user_id = u.id'
        params = []
        conditions = []

        # Build WHERE clause dynamically
        if search_query_val:
            conditions.append('(r.person_name LIKE ? OR r.last_seen_location LIKE ?)')
            params.extend([f'%{search_query_val}%', f'%{search_query_val}%'])
        
        if report_type_filter_val in ['lost', 'found']:
            conditions.append('r.report_type = ?')
            params.append(report_type_filter_val)
        
        if conditions:
            query += ' WHERE ' + ' AND '.join(conditions)

        # Build ORDER BY clause
        if sort_by == 'date_desc':
            query += ' ORDER BY r.report_timestamp DESC'
        elif sort_by == 'date_asc':
            query += ' ORDER BY r.report_timestamp ASC'
        elif sort_by == 'name_asc':
            query += ' ORDER BY r.person_name ASC'
        elif sort_by == 'name_desc':
            query += ' ORDER BY r.person_name DESC'
        else:
            query += ' ORDER BY r.report_timestamp DESC'
        
        reports_raw = db.execute(query, tuple(params)).fetchall()
        
        ### MODIFICATION START: Correctly fetch and assign the photo filename ###
        reports_data = []
        for report in reports_raw:
            report_dict = dict(report)
            
            # Fetch just the FIRST image filename for the list view.
            image_record = db.execute(
                'SELECT filename FROM report_images WHERE report_id = ? LIMIT 1', 
                (report_dict['id'],)
            ).fetchone()
            
            # If an image exists, add its filename to the dictionary. Otherwise, add None.
            # This makes `report.photo_filename` available in the template.
            if image_record:
                report_dict['photo_filename'] = image_record['filename']
            else:
                report_dict['photo_filename'] = None
                
            reports_data.append(report_dict)
        ### MODIFICATION END ###
            
        return render_template(
            'list.html', 
            reports=reports_data, 
            user=user_data, 
            current_sort=sort_by,
            search_query=search_query_val,
            report_type_filter=report_type_filter_val
        )
    
    return redirect(url_for('login'))


@app.route('/report/<int:report_id>')
def report_details(report_id):
    # ... (existing code is unchanged)
    if 'loggedin' not in session:
        return redirect(url_for('login'))

    db = get_db()
    report_data = db.execute(
        'SELECT r.*, u.name as reporter_name, u.contact as reporter_contact FROM reports r JOIN users u ON r.user_id = u.id WHERE r.id = ?',
        (report_id,)
    ).fetchone()

    if report_data is None:
        flash('Report not found.', 'error')
        return redirect(url_for('list_page'))
    
    user_data = db.execute('SELECT * FROM users WHERE id = ?', (session['user_id'],)).fetchone()

    return render_template('report_details.html', report=report_data, user=user_data)


# --- MODIFIED: Route for deleting a report now also deletes its image files ---
@app.route('/delete_report/<int:report_id>', methods=['POST'])
def delete_report(report_id):
    if 'loggedin' not in session:
        return redirect(url_for('login'))

    db = get_db()
    report_to_delete = db.execute('SELECT user_id FROM reports WHERE id = ?', (report_id,)).fetchone()

    if report_to_delete is None:
        flash('Report not found.', 'error')
        return redirect(url_for('list_page'))

    if report_to_delete['user_id'] != session['user_id']:
        flash('You are not authorized to delete this report.', 'error')
        return redirect(url_for('report_details', report_id=report_id))
    
    # Step 1: Get image filenames before deleting the report from DB
    images = db.execute('SELECT filename FROM report_images WHERE report_id = ?', (report_id,)).fetchall()

    # Step 2: Delete the report from DB (this will cascade and delete from `report_images` table too)
    db.execute('DELETE FROM reports WHERE id = ?', (report_id,))
    db.commit()

    # Step 3: Delete the actual image files from the server
    for image in images:
        try:
            os.remove(os.path.join(app.config['UPLOAD_FOLDER'], image['filename']))
        except OSError as e:
            print(f"Error deleting file {image['filename']}: {e}") # Log error for debugging

    flash('Report deleted successfully.', 'success')
    return redirect(url_for('list_page'))


@app.route('/logout')
def logout():
    # ... (existing code is unchanged)
    session.clear()
    flash('You have been logged out.', 'success')
    return redirect(url_for('login'))

if __name__ == '__main__':
    app.run(debug=True)