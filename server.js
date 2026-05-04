require("dotenv").config();

const express = require("express");
const mongoose = require("mongoose");
const cors = require("cors");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const crypto = require("crypto");
const path = require("path");

const Trip = require("./models/Trip");
const User = require("./models/User");

const app = express();

/* ─── MIDDLEWARE ─── */
app.use(cors());
app.use(express.json());
// Serve static HTML/CSS/JS files from the project root
app.use(express.static(path.join(__dirname)));

/* ─── DATABASE ─── */
mongoose
  .connect(process.env.MONGO_URI || "mongodb://localhost:27017/tripx")
  .then(() => console.log("MongoDB Connected ✅"))
  .catch((err) => console.log("MongoDB Error ❌", err));

/* ─── HELPERS ─── */
function generateResetToken() {
  return crypto.randomBytes(32).toString("hex");
}

function normalizeMemberName(memberNames, rawName) {
  const candidate = String(rawName || "").trim().toLowerCase();
  return (
    memberNames.find((name) => name.trim().toLowerCase() === candidate) || null
  );
}

/* ─── JWT MIDDLEWARE ─── */
function verifyToken(req, res, next) {
  const token = req.header("Authorization")?.replace("Bearer ", "");
  if (!token) return res.status(401).json({ error: "No token provided" });
  try {
    const decoded = jwt.verify(
      token,
      process.env.JWT_SECRET || "your-secret-key"
    );
    req.userId = decoded.userId;
    req.userName = decoded.userName;
    next();
  } catch (err) {
    res.status(401).json({ error: "Invalid token" });
  }
}

/* ─── AUTH ROUTES ─── */

// REGISTER
app.post("/auth/register", async (req, res) => {
  try {
    const { name, email, password } = req.body;
    if (!name || !email || !password)
      return res
        .status(400)
        .json({ error: "Name, email, and password are required" });

    const existingUser = await User.findOne({ email: email.toLowerCase() });
    if (existingUser)
      return res.status(400).json({ error: "Email already in use" });

    const hashed = await bcrypt.hash(password, 10);
    const user = new User({ name, email: email.toLowerCase(), password: hashed });
    await user.save();

    const token = jwt.sign(
      { userId: user._id, userName: user.name, userEmail: user.email },
      process.env.JWT_SECRET || "your-secret-key",
      { expiresIn: "7d" }
    );

    res.status(201).json({
      success: true,
      token,
      userId: user._id,
      userName: user.name,
      message: "Account created successfully",
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// LOGIN
app.post("/auth/login", async (req, res) => {
  try {
    const { email, password } = req.body;
    if (!email || !password)
      return res
        .status(400)
        .json({ error: "Email and password are required" });

    const user = await User.findOne({ email: email.toLowerCase() });
    if (!user || !(await bcrypt.compare(password, user.password)))
      return res.status(401).json({ error: "Invalid email or password" });

    const token = jwt.sign(
      { userId: user._id, userName: user.name, userEmail: user.email },
      process.env.JWT_SECRET || "your-secret-key",
      { expiresIn: "7d" }
    );

    res.json({
      success: true,
      token,
      userId: user._id,
      userName: user.name,
      message: "Login successful",
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// VERIFY JWT
app.post("/auth/verify", verifyToken, (req, res) => {
  res.json({ success: true, userId: req.userId, userName: req.userName });
});

// FORGOT PASSWORD — generates token, returns it so frontend can send email via EmailJS
app.post("/auth/forgot-password", async (req, res) => {
  try {
    const { email } = req.body;
    if (!email) return res.status(400).json({ error: "Email is required" });

    const user = await User.findOne({ email: email.toLowerCase() });
    if (!user) {
      // Don't reveal whether the email exists — return same success shape
      return res.json({
        success: true,
        message: "If this email exists, a reset link will be sent",
      });
    }

    const resetToken = generateResetToken();
    user.resetToken = resetToken;
    user.resetTokenExpires = new Date(Date.now() + 3600000); // 1 hour
    await user.save();

    // Return token + user name so the frontend can build the email via EmailJS
    // NOTE: In production, never expose the raw token in an API response that
    // doesn't require authentication. Here we expose it only so the frontend
    // (EmailJS) can construct the reset link without a server-side mailer.
    res.json({
      success: true,
      message: "Reset token generated",
      resetToken,          // used by frontend EmailJS call
      userName: user.name, // used to personalise the email template
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// VERIFY RESET TOKEN (used by reset-password.html on load)
app.post("/auth/verify-reset-token", async (req, res) => {
  try {
    const { token } = req.body;
    if (!token) return res.status(400).json({ error: "Token is required" });

    const user = await User.findOne({
      resetToken: token,
      resetTokenExpires: { $gt: new Date() },
    });
    if (!user)
      return res
        .status(400)
        .json({ error: "Invalid or expired reset token" });

    res.json({ success: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// RESET PASSWORD
app.post("/auth/reset-password", async (req, res) => {
  try {
    const { token, newPassword } = req.body;
    if (!token || !newPassword)
      return res
        .status(400)
        .json({ error: "Token and password are required" });

    const passwordRegex =
      /^(?=.*[A-Z])(?=.*[0-9])(?=.*[!@#$%^&*()\-_=+\[\]{};':"\\|,.<>\/?]).{8,}$/;
    if (!passwordRegex.test(newPassword))
      return res
        .status(400)
        .json({ error: "Password does not meet requirements" });

    const user = await User.findOne({
      resetToken: token,
      resetTokenExpires: { $gt: new Date() },
    });
    if (!user)
      return res
        .status(400)
        .json({ error: "Invalid or expired reset token" });

    user.password = await bcrypt.hash(newPassword, 10);
    user.resetToken = undefined;
    user.resetTokenExpires = undefined;
    await user.save();

    // Return user info so frontend can send a confirmation email via EmailJS
    res.json({
      success: true,
      message: "Password reset successfully",
      userEmail: user.email,
      userName: user.name,
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

/* ─── TRIP ROUTES ─── */

app.get("/", (req, res) => res.send("TripX Backend Running 🚀"));

// GET all trips for logged-in user
app.get("/trips", verifyToken, async (req, res) => {
  try {
    const trips = await Trip.find({ userId: req.userId }).sort({
      createdAt: -1,
    });
    res.json(trips);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// GET single trip
app.get("/trips/:id", verifyToken, async (req, res) => {
  try {
    const trip = await Trip.findOne({
      _id: req.params.id,
      userId: req.userId,
    });
    if (!trip) return res.status(404).json({ error: "Trip not found" });
    res.json(trip);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// CREATE trip
app.post("/trips", verifyToken, async (req, res) => {
  try {
    const trip = new Trip({ userId: req.userId, ...req.body });
    await trip.save();
    res.json(trip);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// DELETE trip
app.delete("/trips/:id", verifyToken, async (req, res) => {
  try {
    const trip = await Trip.findOneAndDelete({
      _id: req.params.id,
      userId: req.userId,
    });
    if (!trip) return res.status(404).json({ error: "Trip not found" });
    res.json({ success: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ADD member
app.post("/trips/:id/members", verifyToken, async (req, res) => {
  try {
    const trip = await Trip.findOne({
      _id: req.params.id,
      userId: req.userId,
    });
    if (!trip) return res.status(404).json({ error: "Trip not found" });
    if (!req.body.name || !req.body.name.trim())
      return res.status(400).json({ error: "Member name is required" });
    trip.members.push({ name: req.body.name.trim() });
    await trip.save();
    res.json(trip);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// DELETE member
app.delete("/trips/:id/members/:memberId", verifyToken, async (req, res) => {
  try {
    const trip = await Trip.findOne({
      _id: req.params.id,
      userId: req.userId,
    });
    if (!trip) return res.status(404).json({ error: "Trip not found" });
    trip.members = trip.members.filter(
      (m) => m._id.toString() !== req.params.memberId
    );
    await trip.save();
    res.json(trip);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ADD expense
app.post("/trips/:id/expenses", verifyToken, async (req, res) => {
  try {
    const trip = await Trip.findOne({
      _id: req.params.id,
      userId: req.userId,
    });
    if (!trip) return res.status(404).json({ error: "Trip not found" });

    const {
      title,
      amount,
      category,
      paidBy,
      splitType,
      membersInvolved,
      customSplit,
      notes,
    } = req.body;

    if (!title || !amount || !paidBy)
      return res
        .status(400)
        .json({ error: "title, amount and paidBy are required" });

    const numericAmount = Number(amount);
    if (!Number.isFinite(numericAmount) || numericAmount <= 0) {
      return res.status(400).json({ error: "Amount must be a valid number" });
    }

    const tripMemberNames = trip.members.map((member) => member.name);
    const normalizedPaidBy = normalizeMemberName(tripMemberNames, paidBy);
    if (!normalizedPaidBy) {
      return res
        .status(400)
        .json({ error: "Paid by must match an existing trip member" });
    }

    const normalizedMembersInvolved = (
      Array.isArray(membersInvolved) && membersInvolved.length
        ? membersInvolved
        : tripMemberNames
    )
      .map((name) => normalizeMemberName(tripMemberNames, name))
      .filter(Boolean);

    const uniqueMembersInvolved = [...new Set(normalizedMembersInvolved)];
    if (!uniqueMembersInvolved.length) {
      return res
        .status(400)
        .json({ error: "At least one valid trip member must be included" });
    }

    const expense = {
      title: title.trim(),
      amount: numericAmount,
      category: category || "misc",
      paidBy: normalizedPaidBy,
      splitType: splitType || "equal",
      membersInvolved: uniqueMembersInvolved,
      notes: notes || "",
    };

    if (
      (splitType === "custom" || splitType === "percent") &&
      customSplit
    ) {
      expense.customSplit = Array.isArray(customSplit)
        ? customSplit
        : Object.entries(customSplit).map(([member, amt]) => ({
            member,
            amount: Number(amt),
          }));
    }

    trip.expenses.push(expense);

    // Update totalPaid for the payer
    const payer = trip.members.find((m) => m.name === normalizedPaidBy);
    if (payer) payer.totalPaid = (payer.totalPaid || 0) + numericAmount;

    await trip.save();
    res.json(trip);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// DELETE expense
app.delete(
  "/trips/:id/expenses/:expenseId",
  verifyToken,
  async (req, res) => {
    try {
      const trip = await Trip.findOne({
        _id: req.params.id,
        userId: req.userId,
      });
      if (!trip) return res.status(404).json({ error: "Trip not found" });

      const expense = trip.expenses.find(
        (e) => e._id.toString() === req.params.expenseId
      );
      if (expense) {
        // Deduct from payer's totalPaid
        const payer = trip.members.find((m) => m.name === expense.paidBy);
        if (payer)
          payer.totalPaid = Math.max(
            0,
            (payer.totalPaid || 0) - expense.amount
          );
      }

      trip.expenses = trip.expenses.filter(
        (e) => e._id.toString() !== req.params.expenseId
      );
      await trip.save();
      res.json(trip);
    } catch (err) {
      res.status(500).json({ error: err.message });
    }
  }
);

/* ─── START ─── */
const PORT = process.env.PORT || 3000;
app.listen(PORT, () =>
  console.log(`Server running on http://localhost:${PORT} 🚀`)
);
