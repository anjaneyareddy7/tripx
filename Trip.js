const mongoose = require("mongoose");

const MemberSchema = new mongoose.Schema({
  name: { type: String, required: true },
  totalPaid: { type: Number, default: 0 }
});

const ExpenseSchema = new mongoose.Schema({
  title: { type: String, required: true },
  amount: { type: Number, required: true },
  category: { type: String, default: "misc" },
  paidBy: { type: String, required: true },
  splitType: { type: String, default: "equal" },
  membersInvolved: [String],
  customSplit: [{ member: String, amount: Number }],
  notes: { type: String, default: "" },
  date: { type: Date, default: Date.now }
});

const TripSchema = new mongoose.Schema({
  userId: { type: mongoose.Schema.Types.ObjectId, ref: "User", required: true },
  name: { type: String, required: true },
  destination: { type: String, default: "" },
  description: { type: String, default: "" },
  budget: { type: Number, default: 0 },
  startDate: { type: Date },
  members: [MemberSchema],
  expenses: [ExpenseSchema]
}, { timestamps: true });

module.exports = mongoose.model("Trip", TripSchema);