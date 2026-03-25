const express = require('express');
const path = require('path');
const cookieParser = require('cookie-parser');
const csrf = require('csurf');

const app = express();
const PORT = 3000;

app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));

app.use(express.urlencoded({ extended: true }));
app.use(cookieParser());
app.use(express.static(path.join(__dirname, 'public')));


const user = {
  id: 1,
  email: 'user@example.com',
};


const csrfProtection = csrf({ cookie: true });

function originRefererGuard(req, res, next) {
  const allowedOrigin = `http://localhost:${PORT}`;
  const origin = req.get('origin');
  const referer = req.get('referer');

  if (origin && origin !== allowedOrigin) {
    return res.status(403).render('secure', {
      email: user.email,
      csrfToken: req.csrfToken(),
      error: 'Запрос отклонён: неверный Origin.',
      success: null,
    });
  }

  if (referer && !referer.startsWith(allowedOrigin)) {
    return res.status(403).render('secure', {
      email: user.email,
      csrfToken: req.csrfToken(),
      error: 'Запрос отклонён: неверный Referer.',
      success: null,
    });
  }

  next();
}

app.get('/', (req, res) => {
  res.render('home', { email: user.email });
});


app.get('/vulnerable', (req, res) => {
  res.render('vulnerable', {
    email: user.email,
    error: null,
    success: null,
  });
});

app.post('/vulnerable/update-email', (req, res) => {
  const newEmail = (req.body.email || '').trim();

  if (!newEmail) {
    return res.status(400).render('vulnerable', {
      email: user.email,
      error: 'Email не может быть пустым.',
      success: null,
    });
  }

  user.email = newEmail;

  return res.render('vulnerable', {
    email: user.email,
    error: null,
    success: 'Email обновлён без какой-либо CSRF-защиты.',
  });
});


app.get('/secure', csrfProtection, (req, res) => {
  res.render('secure', {
    email: user.email,
    csrfToken: req.csrfToken(),
    error: null,
    success: null,
  });
});

app.post('/secure/update-email', csrfProtection, originRefererGuard, (req, res) => {
  const newEmail = (req.body.email || '').trim();

  if (!newEmail) {
    return res.status(400).render('secure', {
      email: user.email,
      csrfToken: req.csrfToken(),
      error: 'Email не может быть пустым.',
      success: null,
    });
  }

  user.email = newEmail;

  return res.render('secure', {
    email: user.email,
    csrfToken: req.csrfToken(),
    error: null,
    success: 'Email обновлён с CSRF-защитой.',
  });
});

app.get('/attack-demo', (req, res) => {
  res.render('attack-demo');
});


app.use((err, req, res, next) => {
  if (err.code === 'EBADCSRFTOKEN') {
    return res.status(403).render('csrf-error', {
      message: 'CSRF-токен отсутствует или неверный. Атака заблокирована.',
      email: user.email,
    });
  }

  next(err);
});

app.listen(PORT, () => {
  console.log(`Сервер запущен на http://localhost:${PORT}`);
});
