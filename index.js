require('dotenv').config();

const express = require('express');
const session = require('express-session');
const MongoStore = require('connect-mongo').default;
const bcrypt = require('bcrypt');
const Joi = require('joi');
const { MongoClient } = require('mongodb');

const app = express();
const PORT = process.env.PORT || 3000;
const SALT_ROUNDS = 12;
const SESSION_EXPIRY = 60 * 60 * 1000; // 1 hour

// MongoDB setup
const mongoUrl = process.env.MONGODB_URL;
let userCollection;

async function connectDB() {
  const client = new MongoClient(mongoUrl);
  await client.connect();
  const db = client.db(process.env.MONGODB_DATABASE);
  userCollection = db.collection('users');
  console.log('Connected to MongoDB');
}
connectDB().catch(console.error);

// Middleware
app.set('view engine', 'ejs');
app.use(express.urlencoded({ extended: false }));
app.use(express.static('public'));

// Session setup
app.use(session({
  secret: process.env.NODE_SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  store: MongoStore.create({
    mongoUrl: mongoUrl,
    dbName: process.env.MONGODB_DATABASE,
    collectionName: 'sessions',
    crypto: { secret: process.env.MONGODB_SESSION_SECRET },
    ttl: SESSION_EXPIRY / 1000,
  }),
  cookie: { maxAge: SESSION_EXPIRY },
}));

// Auth middleware
const requireLogin = (req, res, next) => {
  if (!req.session.name) return res.redirect('/login');
  next();
};

const requireAdmin = (req, res, next) => {
  if (!req.session.name) return res.redirect('/login');
  if (req.session.user_type !== 'admin') {
    return res.status(403).render('403', { name: req.session.name });
  }
  next();
};

// ─── Routes ────────────────────────────────────────────────────────────────

// Home
app.get('/', (req, res) => {
  res.render('index', {
    loggedIn: !!req.session.name,
    name: req.session.name || null,
  });
});

// Signup page
app.get('/signup', (req, res) => {
  res.render('signup', { error: null });
});

// Signup submit
app.post('/signupSubmit', async (req, res) => {
  const { name, email, password } = req.body;

  const schema = Joi.object({
    name: Joi.string().max(50).required(),
    email: Joi.string().email().required(),
    password: Joi.string().max(100).required(),
  });

  const { error } = schema.validate({ name, email, password });

  if (error) {
    const field = error.details[0].context.key;
    const messages = { name: 'Name is required.', email: 'Email is required.', password: 'Password is required.' };
    return res.render('signup', { error: messages[field] || 'Please fill in all fields.' });
  }

  const hashedPassword = await bcrypt.hash(password, SALT_ROUNDS);
  await userCollection.insertOne({ name, email, password: hashedPassword, user_type: 'user' });

  req.session.name = name;
  req.session.email = email;
  req.session.user_type = 'user';

  res.redirect('/members');
});

// Login page
app.get('/login', (req, res) => {
  res.render('login', { error: null });
});

// Login submit
app.post('/loginSubmit', async (req, res) => {
  const { email, password } = req.body;

  const schema = Joi.object({
    email: Joi.string().email().required(),
    password: Joi.string().max(100).required(),
  });

  const { error } = schema.validate({ email, password });
  if (error) {
    return res.render('login', { error: 'Invalid email or password.' });
  }

  const user = await userCollection.findOne({ email });
  if (!user) {
    return res.render('login', { error: 'Invalid email/password combination.' });
  }

  const match = await bcrypt.compare(password, user.password);
  if (!match) {
    return res.render('login', { error: 'Invalid email/password combination.' });
  }

  req.session.name = user.name;
  req.session.email = user.email;
  req.session.user_type = user.user_type || 'user';

  res.redirect('/members');
});

// Members page
app.get('/members', requireLogin, (req, res) => {
  res.render('members', { name: req.session.name });
});

// Logout
app.get('/logout', (req, res) => {
  req.session.destroy(() => res.redirect('/'));
});

// Admin page
app.get('/admin', requireAdmin, async (req, res) => {
  const users = await userCollection.find().toArray();
  res.render('admin', { users, name: req.session.name });
});

// Promote user to admin
app.get('/admin/promote', requireAdmin, async (req, res) => {
  const schema = Joi.object({ username: Joi.string().max(100).required() });
  const { error } = schema.validate({ username: req.query.username });
  if (error) return res.redirect('/admin');

  await userCollection.updateOne({ email: req.query.username }, { $set: { user_type: 'admin' } });
  res.redirect('/admin');
});

// Demote user to regular user
app.get('/admin/demote', requireAdmin, async (req, res) => {
  const schema = Joi.object({ username: Joi.string().max(100).required() });
  const { error } = schema.validate({ username: req.query.username });
  if (error) return res.redirect('/admin');

  await userCollection.updateOne({ email: req.query.username }, { $set: { user_type: 'user' } });
  res.redirect('/admin');
});

// 404
app.use((req, res) => {
  res.status(404).render('404');
});

// Start server
app.listen(PORT, () => console.log(`Server running on port ${PORT}`));
