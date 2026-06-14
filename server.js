const express = require('express');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const fs = require('fs');
const path = require('path');

const app = express();
const PORT = process.env.PORT || 3000;
const JWT_SECRET = 'taskify_live_secret_key';
const DB_FILE = path.join(__dirname, 'db.json');

app.use(express.json());
// This line tells the server to host your HTML file!
app.use(express.static(path.join(__dirname, 'public')));

const readDB = () => {
    if (!fs.existsSync(DB_FILE)) fs.writeFileSync(DB_FILE, JSON.stringify({ users: [], tasks: [] }));
    return JSON.parse(fs.readFileSync(DB_FILE, 'utf8'));
};
const writeDB = (data) => fs.writeFileSync(DB_FILE, JSON.stringify(data, null, 2));

const authenticateToken = (req, res, next) => {
    const token = req.headers['authorization']?.split(' ')[1];
    if (!token) return res.status(401).json({ error: 'Access denied' });
    jwt.verify(token, JWT_SECRET, (err, user) => {
        if (err) return res.status(403).json({ error: 'Invalid token' });
        req.user = user;
        next();
    });
};

app.post('/api/auth/register', async (req, res) => {
    const { username, password } = req.body;
    const db = readDB();
    if (db.users.find(u => u.username === username)) return res.status(400).json({ error: 'Username taken' });
    
    const hashedPassword = await bcrypt.hash(password, 10);
    const userId = Date.now().toString(36);
    db.users.push({ id: userId, username, password: hashedPassword });
    writeDB(db);
    
    const token = jwt.sign({ id: userId, username }, JWT_SECRET);
    res.json({ token, username });
});

app.post('/api/auth/login', async (req, res) => {
    const { username, password } = req.body;
    const db = readDB();
    const user = db.users.find(u => u.username === username);
    if (!user || !(await bcrypt.compare(password, user.password))) return res.status(400).json({ error: 'Invalid credentials' });
    
    const token = jwt.sign({ id: user.id, username: user.username }, JWT_SECRET);
    res.json({ token, username: user.username });
});

app.get('/api/tasks', authenticateToken, (req, res) => {
    res.json(readDB().tasks.filter(t => t.user_id === req.user.id));
});

app.post('/api/tasks', authenticateToken, (req, res) => {
    const db = readDB();
    const newTask = { ...req.body, user_id: req.user.id };
    db.tasks.push(newTask);
    writeDB(db);
    res.json(newTask);
});

app.put('/api/tasks/:id', authenticateToken, (req, res) => {
    const db = readDB();
    const task = db.tasks.find(t => t.id === req.params.id && t.user_id === req.user.id);
    if (task) task.completed = req.body.completed;
    writeDB(db);
    res.json({ success: true });
});

app.delete('/api/tasks/:id', authenticateToken, (req, res) => {
    const db = readDB();
    db.tasks = db.tasks.filter(t => !(t.id === req.params.id && t.user_id === req.user.id));
    writeDB(db);
    res.json({ success: true });
});

app.listen(PORT, () => console.log(`Server live on port ${PORT}`));
