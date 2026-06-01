const express = require('express');
const session = require('express-session');
const cors = require('cors');
const bcrypt = require('bcrypt');
const app = express();
const PORT = 5000;

// ==========================================
// 🛡️ GLOBAL SECURITY MIDDLEWARES
// ==========================================
app.use(express.json());

app.use(cors({
    origin: 'http://localhost:3000', // Adapt contextually to your web frontend port layout
    methods: ['GET', 'POST', 'PUT', 'DELETE'],
    credentials: true // MANDATORY: Directs Express to parse session cookies via cross-origin streams
}));

app.use(session({
    secret: 'system_crypto_hms_token_993', // Standalone configuration variable in deployment
    resave: false,
    saveUninitialized: false,
    cookie: {
        secure: false, // Turn true exclusively if handling protocol via HTTPS
        httpOnly: true,
        maxAge: 1000 * 60 * 60 * 3 // Session block remains active for 3 hours
    }
}));
// ==========================================
// 🗄️ DATABASE CONNECTION
// ==========================================
const mysql = require('mysql2/promise');

const db = mysql.createPool({
    host: 'localhost',
    user: 'root',      // Default XAMPP username
    password: '',      // Default XAMPP password is empty
    database: 'hms',   // Matches your database name from your screenshot
    waitForConnections: true,
    connectionLimit: 10,
    queueLimit: 0
});

// Authorization Check Middleware Interceptor
const requireAuthentication = (req, res, next) => {
    if (req.session && req.session.user) {
        return next();
    }
    return res.status(401).json({ error: "Access Denied. Session unverified. Please log in." });
};


// ==========================================
// 🔐 AUTHENTICATION ROUTE PATHWAYS
// ==========================================

// Create Account (Sign Up)
app.post('/api/auth/register', async (req, res) => {
    const { username, password, role } = req.body;
    if (!username || !password) {
        return res.status(400).json({ error: "All account credential fields required." });
    }

    try {
        const [identityCheck] = await db.query('SELECT Username FROM User WHERE Username = ?', [username]);
        if (identityCheck.length > 0) {
            return res.status(400).json({ error: "Operation aborted. Target username already exists." });
        }

        const structuralSalt = 10;
        const passwordHash = await bcrypt.hash(password, structuralSalt);
        const assignedRole = role || 'Staff';

        await db.query(
            'INSERT INTO User (Username, Password, Role) VALUES (?, ?, ?)',
            [username, passwordHash, assignedRole]
        );

        res.status(201).json({ success: true, message: "System operational account provisioned successfully." });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// Login
app.post('/api/auth/login', async (req, res) => {
    const { username, password } = req.body;
    try {
        const [identityResult] = await db.query('SELECT * FROM User WHERE Username = ?', [username]);
        if (identityResult.length === 0) {
            return res.status(401).json({ error: "Authentication checkpoint failure. Bad credentials." });
        }

        const profileRecord = identityResult[0];
        const tokenMatch = await bcrypt.compare(password, profileRecord.Password);

        if (!tokenMatch) {
            return res.status(401).json({ error: "Authentication checkpoint failure. Bad credentials." });
        }

        // Establish session profile variables
        req.session.user = {
            id: profileRecord.UserID,
            username: profileRecord.Username,
            role: profileRecord.Role
        };

        res.status(200).json({ message: "Login access granted.", profile: req.session.user });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// Logout
app.post('/api/auth/logout', (req, res) => {
    req.session.destroy((err) => {
        if (err) {
            return res.status(500).json({ error: "Session termination request failed." });
        }
        res.clearCookie('connect.sid'); // Erases tracking header fingerprint from target browser client
        res.status(200).json({ message: "Session successfully dropped. User log out execution complete." });
    });
});


// ==========================================
// 👥 PATIENT DATA ENDPOINTS (CRUD)
// ==========================================

// CREATE
app.post('/api/patients', requireAuthentication, async (req, res) => {
    const { firstName, lastName, gender, telephone, address, registrationDate } = req.body;
    try {
        const fallbackDate = registrationDate || new Date().toISOString().slice(0, 10);
        const [executionResult] = await db.query(
            'INSERT INTO Patient (FirstName, LastName, Gender, Telephone, Address, RegistrationDate) VALUES (?, ?, ?, ?, ?, ?)',
            [firstName, lastName, gender, telephone, address, fallbackDate]
        );
        res.status(201).json({ message: "Patient registered.", targetId: executionResult.insertId });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// READ (ALL)
app.get('/api/patients', requireAuthentication, async (req, res) => {
    try {
        const [dataCollection] = await db.query('SELECT * FROM Patient');
        res.status(200).json(dataCollection);
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// READ (SINGLE)
app.get('/api/patients/:id', requireAuthentication, async (req, res) => {
    try {
        const [targetPatient] = await db.query('SELECT * FROM Patient WHERE PatientID = ?', [req.params.id]);
        if (targetPatient.length === 0) return res.status(404).json({ error: "Patient register identity index empty." });
        res.status(200).json(targetPatient[0]);
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// UPDATE
app.put('/api/patients/:id', requireAuthentication, async (req, res) => {
    const { firstName, lastName, gender, telephone, address } = req.body;
    try {
        const [updateExecution] = await db.query(
            'UPDATE Patient SET FirstName = ?, LastName = ?, Gender = ?, Telephone = ?, Address = ? WHERE PatientID = ?',
            [firstName, lastName, gender, telephone, address, req.params.id]
        );
        if (updateExecution.affectedRows === 0) return res.status(404).json({ error: "Update targeted entity missing." });
        res.status(200).json({ message: "Patient database schema object modified successfully." });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// DELETE
app.delete('/api/patients/:id', requireAuthentication, async (req, res) => {
    try {
        const [deletionExecution] = await db.query('DELETE FROM Patient WHERE PatientID = ?', [req.params.id]);
        if (deletionExecution.affectedRows === 0) return res.status(404).json({ error: "Delete target record lookup missing." });
        res.status(200).json({ message: "Patient instance permanently purged from global index." });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});


// ==========================================
// 🩺 DOCTOR DATA ENDPOINTS (CRUD)
// ==========================================

// CREATE
app.post('/api/doctors', requireAuthentication, async (req, res) => {
    const { doctorCode, doctorName, specialization, telephone, email, hireDate } = req.body;
    try {
        await db.query(
            'INSERT INTO Doctor (DoctorCode, DoctorName, Specialization, Telephone, Email, HireDate) VALUES (?, ?, ?, ?, ?, ?)',
            [doctorCode, doctorName, specialization, telephone, email, hireDate]
        );
        res.status(201).json({ message: "Practitioner tracking index created successfully." });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// READ (ALL)
app.get('/api/doctors', requireAuthentication, async (req, res) => {
    try {
        const [doctorRoster] = await db.query('SELECT * FROM Doctor');
        res.status(200).json(doctorRoster);
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// UPDATE
app.put('/api/doctors/:code', requireAuthentication, async (req, res) => {
    const { doctorName, specialization, telephone, email, hireDate } = req.body;
    try {
        const [doctorUpdate] = await db.query(
            'UPDATE Doctor SET DoctorName = ?, Specialization = ?, Telephone = ?, Email = ?, HireDate = ? WHERE DoctorCode = ?',
            [doctorName, specialization, telephone, email, hireDate, req.params.code]
        );
        if (doctorUpdate.affectedRows === 0) return res.status(404).json({ error: "Target practitioner profile entry missing." });
        res.status(200).json({ message: "Doctor parameters verified and edited." });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// DELETE
app.delete('/api/doctors/:code', requireAuthentication, async (req, res) => {
    try {
        const [doctorDelete] = await db.query('DELETE FROM Doctor WHERE DoctorCode = ?', [req.params.code]);
        if (doctorDelete.affectedRows === 0) return res.status(404).json({ error: "Target entity index reference missing." });
        res.status(200).json({ message: "Practitioner entry disconnected from system tracking registry." });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});


// ==========================================
// 📅 APPOINTMENT CALENDAR ENDPOINTS (CRUD)
// ==========================================

// CREATE
app.post('/api/appointments', requireAuthentication, async (req, res) => {
    const { patientId, doctorCode, appointmentDate, diagnosis, treatment, status } = req.body;
    try {
        const [bookingReceipt] = await db.query(
            'INSERT INTO Appointment (PatientID, DoctorCode, AppointmentDate, Diagnosis, Treatment, Status) VALUES (?, ?, ?, ?, ?, ?)',
            [patientId, doctorCode, appointmentDate, diagnosis, treatment, status || 'Scheduled']
        );
        res.status(201).json({ message: "Calendar slot transaction secured.", ticketId: bookingReceipt.insertId });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// READ (ALL WITH RETAINED RELATIONAL JOIN INTERPOLATION)
app.get('/api/appointments', requireAuthentication, async (req, res) => {
    try {
        const relationalLookupQuery = `
            SELECT 
                a.AppointmentID, a.AppointmentDate, a.Diagnosis, a.Treatment, a.Status,
                p.FirstName AS PatientFirstName, p.LastName AS PatientLastName,
                d.DoctorName
            FROM Appointment a
            INNER JOIN Patient p ON a.PatientID = p.PatientID
            INNER JOIN Doctor d ON a.DoctorCode = d.DoctorCode
            ORDER BY a.AppointmentDate ASC
        `;
        const [joinedMatrix] = await db.query(relationalLookupQuery);
        res.status(200).json(joinedMatrix);
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// UPDATE
app.put('/api/appointments/:id', requireAuthentication, async (req, res) => {
    const { appointmentDate, diagnosis, treatment, status } = req.body;
    try {
        const [appointmentModify] = await db.query(
            'UPDATE Appointment SET AppointmentDate = ?, Diagnosis = ?, Treatment = ?, Status = ? WHERE AppointmentID = ?',
            [appointmentDate, diagnosis, treatment, status, req.params.id]
        );
        if (appointmentModify.affectedRows === 0) return res.status(404).json({ error: "Target appointment block timeline missing." });
        res.status(200).json({ message: "Appointment metrics successfully processed and overwritten." });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// DELETE
app.delete('/api/appointments/:id', requireAuthentication, async (req, res) => {
    try {
        const [appointmentPurge] = await db.query('DELETE FROM Appointment WHERE AppointmentID = ?', [req.params.id]);
        if (appointmentPurge.affectedRows === 0) return res.status(404).json({ error: "Target transaction reference id missing." });
        res.status(200).json({ message: "Appointment tracking session deleted from historical system memory." });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});
// ==========================================
// 📊 REPORTS GENERATION ENDPOINTS
// ==========================================

// 1. Appointment History Report
app.get('/api/reports/appointments', requireAuthentication, async (req, res) => {
    try {
        const sql = `
            SELECT 
                p.FirstName, p.LastName, 
                d.DoctorName, 
                a.AppointmentDate, a.Diagnosis, a.Treatment, a.Status
            FROM Appointment a
            JOIN Patient p ON a.PatientID = p.PatientID
            JOIN Doctor d ON a.DoctorCode = d.DoctorCode
            ORDER BY a.AppointmentDate DESC
        `;
        const [results] = await db.query(sql);
        res.json(results);
    } catch (err) { res.status(500).json({ error: err.message }); }
});

// 2. Doctors List
app.get('/api/reports/doctors', requireAuthentication, async (req, res) => {
    try {
        const [results] = await db.query('SELECT * FROM Doctor');
        res.json(results);
    } catch (err) { res.status(500).json({ error: err.message }); }
});

// 3. Patients List
app.get('/api/reports/patients', requireAuthentication, async (req, res) => {
    try {
        const [results] = await db.query('SELECT * FROM Patient');
        res.json(results);
    } catch (err) { res.status(500).json({ error: err.message }); }
});

// 4. Treatment Summary
app.get('/api/reports/treatments', requireAuthentication, async (req, res) => {
    try {
        const sql = `
            SELECT Diagnosis, COUNT(*) as TotalCount 
            FROM Appointment 
            GROUP BY Diagnosis
        `;
        const [results] = await db.query(sql);
        res.json(results);
    } catch (err) { res.status(500).json({ error: err.message }); }
});

// ==========================================
// ⚡ INITIALIZE ENGINE INSTANCE
// ==========================================
app.listen(PORT, () => {
    console.log(`[HMS CORE ENGINE RUNNING]: API channels successfully exposed via port address: ${PORT}`);
});