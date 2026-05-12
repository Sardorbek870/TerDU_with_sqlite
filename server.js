let express = require("express");
let app = express();
let path = require("path");
let session = require("express-session");
let bcrypt = require("bcryptjs");
let db = require("./database");

// Middleware
app.use(express.urlencoded({ extended: true }));
app.use(express.json());
app.use(express.static(__dirname));

app.use(
  session({
    secret: "your-secret-key-change-this",
    resave: false,
    saveUninitialized: false,
    cookie: {
      secure: false,
      httpOnly: true,
      maxAge: 1000 * 60 * 60 * 24,
    },
  }),
);

// Authentication Middleware
function isAuthenticated(req, res, next) {
  if (req.session.userId) {
    next();
  } else {
    res.redirect("/login.html");
  }
}

// Routes
app.get("/", function (req, res) {
  res.sendFile(path.join(__dirname, "index.html"));
});

app.get("/about", function (req, res) {
  res.sendFile(path.join(__dirname, "about.html"));
});

app.get("/contact", function (req, res) {
  res.sendFile(path.join(__dirname, "contact.html"));
});

app.get("/articles", function (req, res) {
  res.sendFile(path.join(__dirname, "articles.html"));
});

// ================= SIGNUP =================

app.post("/api/signup", function (req, res) {
  let { username, email, password, confirmPassword } = req.body;

  username = username.trim();
  email = email.trim().toLowerCase();

  // Validation
  if (!username || !email || !password || !confirmPassword) {
    return res.json({
      success: false,
      message: "All fields are required",
    });
  }

  if (password !== confirmPassword) {
    return res.json({
      success: false,
      message: "Passwords do not match",
    });
  }

  if (password.length < 6) {
    return res.json({
      success: false,
      message: "Password must be at least 6 characters",
    });
  }

  // Check existing user
  db.get(
    "SELECT * FROM users WHERE username = ? OR email = ?",
    [username, email],
    function (err, row) {
      if (err) {
        console.error(err);

        return res.json({
          success: false,
          message: "Database error",
        });
      }

      if (row) {
        return res.json({
          success: false,
          message: "Username or email already exists",
        });
      }

      // Hash password
      const hashedPassword = bcrypt.hashSync(password, 10);

      // Insert user
      db.run(
        "INSERT INTO users (username, email, password) VALUES (?, ?, ?)",
        [username, email, hashedPassword],
        function (err) {
          if (err) {
            console.error(err);

            return res.json({
              success: false,
              message: "Error creating account",
            });
          }

          return res.json({
            success: true,
            message: "Signup successful! Please login.",
          });
        },
      );
    },
  );
});

// ================= LOGIN =================

app.post("/api/login", function (req, res) {
  let { username, password } = req.body;

  username = username.trim();

  if (!username || !password) {
    return res.json({
      success: false,
      message: "Username and password are required",
    });
  }

  db.get(
    "SELECT * FROM users WHERE username = ?",
    [username],
    function (err, user) {
      if (err) {
        console.error(err);

        return res.json({
          success: false,
          message: "Database error",
        });
      }

      if (!user) {
        return res.json({
          success: false,
          message: "Invalid username or password",
        });
      }

      // Compare password
      const isPasswordValid = bcrypt.compareSync(
        password,
        user.password,
      );

      if (!isPasswordValid) {
        return res.json({
          success: false,
          message: "Invalid username or password",
        });
      }

      // Create session
      req.session.userId = user.id;
      req.session.username = user.username;

      return res.json({
        success: true,
        message: "Login successful!",
        redirect: "/",
      });
    },
  );
});

// ================= LOGOUT =================

app.get("/api/logout", function (req, res) {
  req.session.destroy(function (err) {
    if (err) {
      return res.json({
        success: false,
        message: "Error logging out",
      });
    }

    res.json({
      success: true,
      message: "Logged out successfully",
    });
  });
});

// ================= AUTH STATUS =================

app.get("/api/auth-status", function (req, res) {
  if (req.session.userId) {
    res.json({
      authenticated: true,
      username: req.session.username,
    });
  } else {
    res.json({
      authenticated: false,
    });
  }
});

// ================= MESSAGES =================

app.post("/api/messages", isAuthenticated, function (req, res) {
  const { message } = req.body;

  if (!message || !message.trim()) {
    return res.json({
      success: false,
      message: "Please enter a message.",
    });
  }

  db.run(
    "INSERT INTO messages (user_id, message) VALUES (?, ?)",
    [req.session.userId, message.trim()],
    function (err) {
      if (err) {
        console.error(err);

        return res.json({
          success: false,
          message: "Error sending message.",
        });
      }

      return res.json({
        success: true,
        message: "Message sent successfully.",
      });
    },
  );
});

app.get("/api/messages", function (req, res) {
  db.all(
    `
    SELECT 
      m.id,
      m.message,
      m.created_at,
      u.username
    FROM messages m
    JOIN users u
      ON u.id = m.user_id
    ORDER BY m.created_at DESC
    `,
    [],
    function (err, rows) {
      if (err) {
        console.error(err);

        return res.json({
          success: false,
          messages: [],
        });
      }

      res.json({
        success: true,
        messages: rows,
      });
    },
  );
});

// ================= SERVER =================

let PORT = process.env.PORT || 3000;

app.listen(PORT, function () {
  console.log(`Server is running on port ${PORT}`);
});