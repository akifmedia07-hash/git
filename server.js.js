const express = require('express');
const cors = require('cors');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const sqlite3 = require('sqlite3').verbose();
const path = require('path');
require('dotenv').config();

const app = express();
app.use(cors());
app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(express.static(path.join(__dirname)));

const dbPath = path.join(__dirname, 'mindai.db');
const db = new sqlite3.Database(dbPath, (err) => {
  if (err) {
    console.error('Database connection error:', err);
  } else {
    console.log('✅ Connected to SQLite database');
  }
});

const JWT_SECRET = process.env.JWT_SECRET || 'your-secret-key-change-this';

// Create tables
db.serialize(() => {
  db.run(
    `CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      email TEXT UNIQUE NOT NULL,
      password TEXT NOT NULL,
      name TEXT NOT NULL,
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    )`
  );

  db.run(
    `CREATE TABLE IF NOT EXISTS conversations (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER NOT NULL,
      title TEXT DEFAULT 'New Chat',
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY (user_id) REFERENCES users(id)
    )`
  );

  db.run(
    `CREATE TABLE IF NOT EXISTS messages (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      conversation_id INTEGER NOT NULL,
      sender TEXT NOT NULL,
      content TEXT NOT NULL,
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY (conversation_id) REFERENCES conversations(id)
    )`
  );
});

// Middleware: Verify JWT Token
const verify = (req, res, next) => {
  const token = req.headers.authorization?.split(' ')[1];
  if (!token) {
    return res.status(401).json({ error: 'No token provided' });
  }
  try {
    jwt.verify(token, JWT_SECRET);
    req.userId = jwt.decode(token).userId;
    next();
  } catch (e) {
    res.status(401).json({ error: 'Invalid token' });
  }
};

// ==================== AUTH ROUTES ====================

// Signup
app.post('/api/auth/signup', async (req, res) => {
  try {
    const { email, password, name } = req.body;

    if (!email || !password || !name) {
      return res.status(400).json({ error: 'All fields are required' });
    }

    const hash = await bcrypt.hash(password, 10);

    db.run(
      'INSERT INTO users (email, password, name) VALUES (?, ?, ?)',
      [email, hash, name],
      function(err) {
        if (err) {
          if (err.message.includes('UNIQUE constraint failed')) {
            return res.status(400).json({ error: 'Email already exists' });
          }
          return res.status(500).json({ error: 'Server error' });
        }

        const token = jwt.sign({ userId: this.lastID, email }, JWT_SECRET, {
          expiresIn: '7d'
        });

        res.json({
          success: true,
          token,
          user: { id: this.lastID, email, name }
        });
      }
    );
  } catch (err) {
    console.error('Signup error:', err);
    res.status(500).json({ error: 'Server error' });
  }
});

// Login
app.post('/api/auth/login', (req, res) => {
  try {
    const { email, password } = req.body;

    if (!email || !password) {
      return res.status(400).json({ error: 'Email and password are required' });
    }

    db.get('SELECT * FROM users WHERE email = ?', [email], async (err, user) => {
      if (err) {
        return res.status(500).json({ error: 'Server error' });
      }

      if (!user) {
        return res.status(401).json({ error: 'Invalid email or password' });
      }

      try {
        const valid = await bcrypt.compare(password, user.password);
        if (!valid) {
          return res.status(401).json({ error: 'Invalid email or password' });
        }

        const token = jwt.sign({ userId: user.id, email }, JWT_SECRET, {
          expiresIn: '7d'
        });

        res.json({
          success: true,
          token,
          user: { id: user.id, email, name: user.name }
        });
      } catch (err) {
        console.error('Password compare error:', err);
        res.status(500).json({ error: 'Server error' });
      }
    });
  } catch (err) {
    console.error('Login error:', err);
    res.status(500).json({ error: 'Server error' });
  }
});

// ==================== CONVERSATION ROUTES ====================

// Get all conversations for user
app.get('/api/conversations', verify, (req, res) => {
  try {
    db.all(
      'SELECT * FROM conversations WHERE user_id = ? ORDER BY created_at DESC',
      [req.userId],
      (err, conversations) => {
        if (err) {
          console.error('Get conversations error:', err);
          return res.status(500).json({ error: 'Server error' });
        }
        res.json(conversations || []);
      }
    );
  } catch (err) {
    console.error('Conversations error:', err);
    res.status(500).json({ error: 'Server error' });
  }
});

// Create new conversation
app.post('/api/conversations', verify, (req, res) => {
  try {
    db.run(
      'INSERT INTO conversations (user_id, title) VALUES (?, ?)',
      [req.userId, 'New Chat'],
      function(err) {
        if (err) {
          console.error('Create conversation error:', err);
          return res.status(500).json({ error: 'Server error' });
        }
        res.json({ id: this.lastID, title: 'New Chat', user_id: req.userId });
      }
    );
  } catch (err) {
    console.error('Create conversation error:', err);
    res.status(500).json({ error: 'Server error' });
  }
});

// ==================== MESSAGE ROUTES ====================

// Get messages from a conversation
app.get('/api/conversations/:id/messages', verify, (req, res) => {
  try {
    db.all(
      'SELECT * FROM messages WHERE conversation_id = ? ORDER BY created_at ASC',
      [req.params.id],
      (err, messages) => {
        if (err) {
          console.error('Get messages error:', err);
          return res.status(500).json({ error: 'Server error' });
        }
        res.json(messages || []);
      }
    );
  } catch (err) {
    console.error('Get messages error:', err);
    res.status(500).json({ error: 'Server error' });
  }
});

// Send message and get AI response
app.post('/api/conversations/:id/messages', verify, (req, res) => {
  try {
    const { content } = req.body;
    const conversationId = req.params.id;

    if (!content || content.trim() === '') {
      return res.status(400).json({ error: 'Message content is required' });
    }

    // Insert user message
    db.run(
      'INSERT INTO messages (conversation_id, sender, content) VALUES (?, ?, ?)',
      [conversationId, 'user', content.trim()],
      function(userErr) {
        if (userErr) {
          console.error('Insert user message error:', userErr);
          return res.status(500).json({ error: 'Server error' });
        }

        // Generate AI response
        const response = generateAIResponse(content);

        // Insert AI response
        db.run(
          'INSERT INTO messages (conversation_id, sender, content) VALUES (?, ?, ?)',
          [conversationId, 'assistant', response],
          function(aiErr) {
            if (aiErr) {
              console.error('Insert AI message error:', aiErr);
              return res.status(500).json({ error: 'Server error' });
            }
            res.json({
              id: this.lastID,
              sender: 'assistant',
              content: response,
              conversation_id: conversationId
            });
          }
        );
      }
    );
  } catch (err) {
    console.error('Send message error:', err);
    res.status(500).json({ error: 'Server error' });
  }
});

// ==================== AI RESPONSE GENERATOR ====================

function generateAIResponse(userMessage) {
  const message = userMessage.toLowerCase();
  let response = "Thank you for sharing. I'm here to listen and support you. Feel free to talk about anything that's on your mind.";

  if (message.includes('stress') || message.includes('stressed')) {
    response = "I hear you're stressed. Here are some things that might help:\n• Take deep breathing exercises (4-7-8 technique)\n• Try light exercise or yoga\n• Talk to someone you trust\n• Take breaks from work\n• Practice meditation";
  } else if (message.includes('anxiety') || message.includes('anxious') || message.includes('panic')) {
    response = "Anxiety can be challenging. Here are some strategies:\n• Grounding techniques (5 senses method)\n• Progressive muscle relaxation\n• Regular exercise\n• Limit caffeine\n• Talk to a professional if it persists";
  } else if (message.includes('sleep') || message.includes('insomnia') || message.includes('tired') || message.includes('exhausted')) {
    response = "Sleep issues are common. Try these tips:\n• Keep a regular sleep schedule\n• Avoid screens 1 hour before bed\n• Keep your room cool and dark\n• Limit caffeine after 2pm\n• Try relaxation exercises";
  } else if (message.includes('exam') || message.includes('study') || message.includes('test') || message.includes('homework')) {
    response = "Study tips for better success:\n• Create a study schedule\n• Break material into chunks\n• Take regular breaks (Pomodoro technique)\n• Get enough sleep\n• Exercise to improve focus\n• Form a study group";
  } else if (message.includes('sad') || message.includes('depressed') || message.includes('depression') || message.includes('unhappy')) {
    response = "I'm sorry you're feeling sad. These might help:\n• Reach out to friends or family\n• Engage in activities you enjoy\n• Exercise regularly\n• Consider professional help\n• Practice self-compassion\n• Go outside and get some sunlight";
  } else if (message.includes('angry') || message.includes('frustrated') || message.includes('irritated')) {
    response = "I understand you're frustrated. Here's what might help:\n• Take a break and cool down\n• Practice deep breathing\n• Go for a walk\n• Write down your feelings\n• Talk it out with someone\n• Exercise to release anger";
  } else if (message.includes('lonely') || message.includes('alone') || message.includes('isolated')) {
    response = "Feeling alone is tough. Here are some suggestions:\n• Reach out to friends or family\n• Join a club or community group\n• Volunteer or help others\n• Take an online class\n• Start a hobby where you meet people\n• Consider talking to a counselor";
  } else if (message.includes('help')) {
    response = "I'm here to help! I can support you with:\n• Stress and anxiety management\n• Sleep and rest issues\n• Study and academic challenges\n• Emotional wellbeing\n• Daily life challenges\n• Mood and feelings\n\nFeel free to share what's on your mind.";
  } else if (message.includes('hello') || message.includes('hi') || message.includes('hey')) {
    response = "Hello! Welcome to MindAI. I'm here to listen and support you. What's on your mind today?";
  }

  return response;
}

// ==================== SERVE STATIC FILES ====================

// Serve app.html for root
app.get('/', (req, res) => {
  res.sendFile(path.join(__dirname, 'app.html'));
});

// Catch all other routes and serve app.html
app.get('*', (req, res) => {
  res.sendFile(path.join(__dirname, 'app.html'));
});

// ==================== START SERVER ====================

const PORT = process.env.PORT || 5000;
app.listen(PORT, () => {
  console.log(`\n`);
  console.log(`🚀 MindAI Server running on http://localhost:${PORT}`);
  console.log(`💭 Open http://localhost:${PORT} in your browser`);
  console.log(`📁 Database: ${dbPath}`);
  console.log(`\n`);
});
