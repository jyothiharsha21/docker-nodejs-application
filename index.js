// ============================================
// COMPLETE HOSPITAL WEBSITE - Single File
// ============================================

const express = require('express');
const mongoose = require('mongoose');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const session = require('express-session');
const passport = require('passport');
const LocalStrategy = require('passport-local').Strategy;
const JWTStrategy = require('passport-jwt').Strategy;
const ExtractJWT = require('passport-jwt').ExtractJwt;
const expressLayouts = require('express-ejs-layouts');
const { body, validationResult } = require('express-validator');
const rateLimit = require('express-rate-limit');
const helmet = require('helmet');
const cors = require('cors');
const compression = require('compression');
const morgan = require('morgan');
const nodemailer = require('nodemailer');
const multer = require('multer');
const moment = require('moment');
const { v4: uuidv4 } = require('uuid');
const path = require('path');
const dotenv = require('dotenv');

// Load environment variables
dotenv.config();

// ============================================
// DATABASE SCHEMAS (MongoDB Models)
// ============================================

// User Schema
const userSchema = new mongoose.Schema({
  firstName: { type: String, required: true, trim: true },
  lastName: { type: String, required: true, trim: true },
  email: { type: String, required: true, unique: true, lowercase: true, trim: true },
  password: { type: String, required: true, minlength: 6 },
  role: { type: String, enum: ['patient', 'doctor', 'admin', 'staff'], default: 'patient' },
  phone: { type: String, required: true },
  dateOfBirth: Date,
  gender: { type: String, enum: ['male', 'female', 'other'] },
  address: {
    street: String,
    city: String,
    state: String,
    zipCode: String,
    country: String
  },
  profilePicture: { type: String, default: 'default.jpg' },
  isActive: { type: Boolean, default: true },
  lastLogin: Date,
  resetPasswordToken: String,
  resetPasswordExpire: Date,
  specialization: String, // For doctors
  experience: Number, // For doctors
  qualifications: [String], // For doctors
  consultationFee: Number, // For doctors
  availableDays: [String], // For doctors
  availableTimeSlots: [String], // For doctors
  emergencyContact: String,
  bloodGroup: String,
  allergies: [String],
  medicalHistory: [String]
}, { timestamps: true });

// Pre-save middleware to hash password
userSchema.pre('save', async function(next) {
  if (!this.isModified('password')) return next();
  const salt = await bcrypt.genSalt(10);
  this.password = await bcrypt.hash(this.password, salt);
  next();
});

// Method to compare password
userSchema.methods.matchPassword = async function(enteredPassword) {
  return await bcrypt.compare(enteredPassword, this.password);
};

// Method to generate JWT token
userSchema.methods.getSignedJwtToken = function() {
  return jwt.sign(
    { id: this._id, email: this.email, role: this.role },
    process.env.JWT_SECRET || 'your-secret-key',
    { expiresIn: process.env.JWT_EXPIRE || '7d' }
  );
};

// Department Schema
const departmentSchema = new mongoose.Schema({
  name: { type: String, required: true, unique: true },
  description: String,
  head: { type: mongoose.Schema.Types.ObjectId, ref: 'User' },
  location: String,
  phone: String,
  email: String,
  isActive: { type: Boolean, default: true }
}, { timestamps: true });

// Appointment Schema
const appointmentSchema = new mongoose.Schema({
  patient: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
  doctor: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
  department: { type: mongoose.Schema.Types.ObjectId, ref: 'Department' },
  date: { type: Date, required: true },
  time: { type: String, required: true },
  status: {
    type: String,
    enum: ['scheduled', 'confirmed', 'completed', 'cancelled', 'no-show'],
    default: 'scheduled'
  },
  symptoms: String,
  notes: String,
  prescription: [{
    medicine: String,
    dosage: String,
    frequency: String,
    duration: String,
    instructions: String
  }],
  diagnosis: String,
  followUpDate: Date,
  isEmergency: { type: Boolean, default: false }
}, { timestamps: true });

// Prescription Schema
const prescriptionSchema = new mongoose.Schema({
  patient: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
  doctor: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
  appointment: { type: mongoose.Schema.Types.ObjectId, ref: 'Appointment' },
  medications: [{
    name: { type: String, required: true },
    dosage: { type: String, required: true },
    frequency: { type: String, required: true },
    duration: { type: String, required: true },
    instructions: String,
    quantity: Number,
    refills: Number
  }],
  diagnosis: String,
  notes: String,
  issuedDate: { type: Date, default: Date.now },
  expiryDate: Date,
  isActive: { type: Boolean, default: true }
}, { timestamps: true });

// Medical Record Schema
const medicalRecordSchema = new mongoose.Schema({
  patient: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
  doctor: { type: mongoose.Schema.Types.ObjectId, ref: 'User' },
  recordType: {
    type: String,
    enum: ['consultation', 'lab_report', 'imaging', 'surgery', 'vaccination', 'other'],
    required: true
  },
  title: { type: String, required: true },
  description: String,
  date: { type: Date, default: Date.now },
  attachments: [{
    filename: String,
    filepath: String,
    filetype: String,
    uploadDate: { type: Date, default: Date.now }
  }],
  diagnosis: String,
  treatment: String,
  notes: String,
  isConfidential: { type: Boolean, default: false }
}, { timestamps: true });

// Billing Schema
const billingSchema = new mongoose.Schema({
  patient: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
  appointment: { type: mongoose.Schema.Types.ObjectId, ref: 'Appointment' },
  invoiceNumber: { type: String, unique: true, required: true },
  items: [{
    description: { type: String, required: true },
    quantity: { type: Number, required: true, min: 1 },
    unitPrice: { type: Number, required: true, min: 0 },
    total: { type: Number, required: true, min: 0 }
  }],
  subtotal: { type: Number, required: true, min: 0 },
  tax: { type: Number, default: 0 },
  total: { type: Number, required: true, min: 0 },
  status: {
    type: String,
    enum: ['pending', 'paid', 'cancelled', 'refunded'],
    default: 'pending'
  },
  paymentMethod: {
    type: String,
    enum: ['cash', 'credit_card', 'debit_card', 'insurance', 'online'],
    required: false
  },
  paymentDate: Date,
  dueDate: Date,
  notes: String
}, { timestamps: true });

// ============================================
// CREATE MODELS
// ============================================

const User = mongoose.model('User', userSchema);
const Department = mongoose.model('Department', departmentSchema);
const Appointment = mongoose.model('Appointment', appointmentSchema);
const Prescription = mongoose.model('Prescription', prescriptionSchema);
const MedicalRecord = mongoose.model('MedicalRecord', medicalRecordSchema);
const Billing = mongoose.model('Billing', billingSchema);

// ============================================
// EXPRESS APP SETUP
// ============================================

const app = express();

// ============================================
// MIDDLEWARE CONFIGURATION
// ============================================

// Security middleware
app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      styleSrc: ["'self'", "'unsafe-inline'", "https://cdnjs.cloudflare.com", "https://cdn.jsdelivr.net"],
      scriptSrc: ["'self'", "'unsafe-inline'", "https://cdnjs.cloudflare.com"],
      imgSrc: ["'self'", "data:", "https:"],
    },
  },
}));

// Rate limiting
const limiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 100,
  message: 'Too many requests from this IP, please try again later.'
});
app.use('/api', limiter);

// CORS
app.use(cors({
  origin: process.env.CLIENT_URL || 'http://localhost:3000',
  credentials: true,
}));

// Compression
app.use(compression());

// Body parser
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

// Logging
if (process.env.NODE_ENV === 'development') {
  app.use(morgan('dev'));
}

// Session
app.use(session({
  secret: process.env.SESSION_SECRET || 'your-session-secret',
  resave: false,
  saveUninitialized: false,
  cookie: {
    secure: process.env.NODE_ENV === 'production',
    httpOnly: true,
    maxAge: 7 * 24 * 60 * 60 * 1000
  }
}));

// ============================================
// PASSPORT AUTHENTICATION
// ============================================

// Local Strategy
passport.use(new LocalStrategy(
  { usernameField: 'email' },
  async (email, password, done) => {
    try {
      const user = await User.findOne({ email });
      if (!user) {
        return done(null, false, { message: 'Invalid email or password' });
      }
      if (!user.isActive) {
        return done(null, false, { message: 'Account is deactivated' });
      }
      const isMatch = await user.matchPassword(password);
      if (!isMatch) {
        return done(null, false, { message: 'Invalid email or password' });
      }
      return done(null, user);
    } catch (error) {
      return done(error);
    }
  }
));

// JWT Strategy
const opts = {
  jwtFromRequest: ExtractJWT.fromAuthHeaderAsBearerToken(),
  secretOrKey: process.env.JWT_SECRET || 'your-secret-key',
};

passport.use(new JWTStrategy(opts, async (jwt_payload, done) => {
  try {
    const user = await User.findById(jwt_payload.id);
    if (user && user.isActive) {
      return done(null, user);
    }
    return done(null, false);
  } catch (error) {
    return done(error, false);
  }
}));

passport.serializeUser((user, done) => {
  done(null, user.id);
});

passport.deserializeUser(async (id, done) => {
  try {
    const user = await User.findById(id);
    done(null, user);
  } catch (error) {
    done(error, null);
  }
});

app.use(passport.initialize());
app.use(passport.session());

// ============================================
// VIEW ENGINE SETUP
// ============================================

app.use(expressLayouts);
app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));
app.set('layout', 'layout');

// Static files
app.use(express.static(path.join(__dirname, 'public')));

// Make user available to all views
app.use((req, res, next) => {
  res.locals.user = req.user || null;
  res.locals.currentPath = req.path;
  res.locals.moment = moment;
  next();
});

// ============================================
// MULTER CONFIGURATION (File Upload)
// ============================================

const storage = multer.diskStorage({
  destination: (req, file, cb) => {
    cb(null, './public/uploads/');
  },
  filename: (req, file, cb) => {
    const uniqueName = `${Date.now()}-${Math.round(Math.random() * 1E9)}${path.extname(file.originalname)}`;
    cb(null, uniqueName);
  }
});

const fileFilter = (req, file, cb) => {
  const allowedTypes = /jpeg|jpg|png|gif|pdf|doc|docx/;
  const extname = allowedTypes.test(path.extname(file.originalname).toLowerCase());
  const mimetype = allowedTypes.test(file.mimetype);
  if (mimetype && extname) {
    return cb(null, true);
  }
  cb(new Error('Only images and documents are allowed'));
};

const upload = multer({
  storage: storage,
  limits: { fileSize: 5 * 1024 * 1024 }, // 5MB
  fileFilter: fileFilter
});

// ============================================
// EMAIL CONFIGURATION
// ============================================

const sendEmail = async (options) => {
  try {
    const transporter = nodemailer.createTransport({
      host: process.env.EMAIL_HOST || 'smtp.gmail.com',
      port: process.env.EMAIL_PORT || 587,
      secure: false,
      auth: {
        user: process.env.EMAIL_USER,
        pass: process.env.EMAIL_PASSWORD,
      },
    });

    const mailOptions = {
      from: `Hospital System <${process.env.EMAIL_USER}>`,
      to: options.to,
      subject: options.subject,
      html: options.html,
    };

    await transporter.sendMail(mailOptions);
  } catch (error) {
    console.error('Email sending failed:', error);
  }
};

// ============================================
// MIDDLEWARE FUNCTIONS
// ============================================

// Protect routes
const protect = async (req, res, next) => {
  let token;
  if (req.headers.authorization && req.headers.authorization.startsWith('Bearer')) {
    token = req.headers.authorization.split(' ')[1];
  } else if (req.session && req.session.token) {
    token = req.session.token;
  }

  if (!token) {
    return res.status(401).json({ message: 'Not authorized' });
  }

  try {
    const decoded = jwt.verify(token, process.env.JWT_SECRET || 'your-secret-key');
    const user = await User.findById(decoded.id);
    if (!user || !user.isActive) {
      return res.status(401).json({ message: 'Not authorized' });
    }
    req.user = user;
    next();
  } catch (error) {
    return res.status(401).json({ message: 'Not authorized' });
  }
};

// Authorize roles
const authorize = (...roles) => {
  return (req, res, next) => {
    if (!roles.includes(req.user.role)) {
      return res.status(403).json({ message: 'Not authorized for this role' });
    }
    next();
  };
};

// Check if authenticated (for views)
const isAuthenticated = (req, res, next) => {
  if (req.user) return next();
  res.redirect('/login');
};

// Check if not authenticated (for views)
const isNotAuthenticated = (req, res, next) => {
  if (!req.user) return next();
  res.redirect('/dashboard');
};

// ============================================
// API ROUTES
// ============================================

// ---------- AUTH ROUTES ----------

// Register
app.post('/api/auth/register', [
  body('firstName').notEmpty().withMessage('First name is required'),
  body('lastName').notEmpty().withMessage('Last name is required'),
  body('email').isEmail().withMessage('Valid email is required'),
  body('password').isLength({ min: 6 }).withMessage('Password must be at least 6 characters'),
  body('phone').notEmpty().withMessage('Phone number is required'),
], async (req, res) => {
  try {
    const errors = validationResult(req);
    if (!errors.isEmpty()) {
      return res.status(400).json({ errors: errors.array() });
    }

    const { firstName, lastName, email, password, phone, role } = req.body;

    const userExists = await User.findOne({ email });
    if (userExists) {
      return res.status(400).json({ message: 'User already exists' });
    }

    const user = await User.create({
      firstName,
      lastName,
      email,
      password,
      phone,
      role: role || 'patient',
    });

    const token = user.getSignedJwtToken();

    res.status(201).json({
      success: true,
      token,
      user: {
        id: user._id,
        firstName: user.firstName,
        lastName: user.lastName,
        email: user.email,
        role: user.role,
      },
    });
  } catch (error) {
    res.status(500).json({ message: 'Server error', error: error.message });
  }
});

// Login
app.post('/api/auth/login', [
  body('email').isEmail().withMessage('Valid email is required'),
  body('password').notEmpty().withMessage('Password is required'),
], async (req, res) => {
  try {
    const errors = validationResult(req);
    if (!errors.isEmpty()) {
      return res.status(400).json({ errors: errors.array() });
    }

    const { email, password } = req.body;

    const user = await User.findOne({ email });
    if (!user || !user.isActive) {
      return res.status(401).json({ message: 'Invalid credentials' });
    }

    const isMatch = await user.matchPassword(password);
    if (!isMatch) {
      return res.status(401).json({ message: 'Invalid credentials' });
    }

    user.lastLogin = Date.now();
    await user.save();

    const token = user.getSignedJwtToken();
    req.session.token = token;

    res.json({
      success: true,
      token,
      user: {
        id: user._id,
        firstName: user.firstName,
        lastName: user.lastName,
        email: user.email,
        role: user.role,
      },
    });
  } catch (error) {
    res.status(500).json({ message: 'Server error' });
  }
});

// Get current user
app.get('/api/auth/me', protect, async (req, res) => {
  res.json({ success: true, user: req.user });
});

// Logout
app.get('/api/auth/logout', protect, (req, res) => {
  req.session.destroy();
  res.json({ success: true, message: 'Logged out' });
});

// ---------- APPOINTMENT ROUTES ----------

// Get all appointments
app.get('/api/appointments', protect, async (req, res) => {
  try {
    let query = {};
    if (req.user.role === 'patient') {
      query.patient = req.user._id;
    } else if (req.user.role === 'doctor') {
      query.doctor = req.user._id;
    }

    const appointments = await Appointment.find(query)
      .populate('patient', 'firstName lastName email phone')
      .populate('doctor', 'firstName lastName email specialization')
      .populate('department', 'name')
      .sort({ date: -1 });

    res.json({ success: true, count: appointments.length, appointments });
  } catch (error) {
    res.status(500).json({ message: 'Server error' });
  }
});

// Create appointment
app.post('/api/appointments', protect, async (req, res) => {
  try {
    const { doctorId, date, time, symptoms, notes, departmentId, isEmergency } = req.body;

    const appointment = await Appointment.create({
      patient: req.user._id,
      doctor: doctorId,
      department: departmentId,
      date,
      time,
      symptoms,
      notes,
      isEmergency: isEmergency || false,
      status: 'scheduled'
    });

    // Send confirmation email
    const doctor = await User.findById(doctorId);
    const patient = req.user;
    await sendEmail({
      to: patient.email,
      subject: 'Appointment Confirmation',
      html: `
        <h1>Appointment Confirmed</h1>
        <p>Dear ${patient.firstName},</p>
        <p>Your appointment with Dr. ${doctor.firstName} ${doctor.lastName} has been scheduled.</p>
        <p>Date: ${moment(date).format('MMMM D, YYYY')}</p>
        <p>Time: ${time}</p>
        <p>Status: Scheduled</p>
      `
    });

    res.status(201).json({ success: true, appointment });
  } catch (error) {
    res.status(500).json({ message: 'Server error', error: error.message });
  }
});

// Update appointment status
app.put('/api/appointments/:id', protect, async (req, res) => {
  try {
    const appointment = await Appointment.findById(req.params.id);
    if (!appointment) {
      return res.status(404).json({ message: 'Appointment not found' });
    }

    // Check authorization
    if (req.user.role === 'patient' && appointment.patient.toString() !== req.user._id.toString()) {
      return res.status(403).json({ message: 'Not authorized' });
    }
    if (req.user.role === 'doctor' && appointment.doctor.toString() !== req.user._id.toString()) {
      return res.status(403).json({ message: 'Not authorized' });
    }

    const { status, notes, diagnosis, prescription } = req.body;
    appointment.status = status || appointment.status;
    appointment.notes = notes || appointment.notes;
    appointment.diagnosis = diagnosis || appointment.diagnosis;
    appointment.prescription = prescription || appointment.prescription;

    await appointment.save();

    res.json({ success: true, appointment });
  } catch (error) {
    res.status(500).json({ message: 'Server error' });
  }
});

// ---------- DOCTOR ROUTES ----------

// Get all doctors
app.get('/api/doctors', async (req, res) => {
  try {
    const { specialization, city } = req.query;
    let query = { role: 'doctor', isActive: true };
    
    if (specialization) {
      query.specialization = { $regex: specialization, $options: 'i' };
    }
    if (city) {
      query['address.city'] = { $regex: city, $options: 'i' };
    }

    const doctors = await User.find(query)
      .select('firstName lastName email phone specialization experience qualifications consultationFee availableDays availableTimeSlots address profilePicture')
      .sort({ firstName: 1 });

    res.json({ success: true, count: doctors.length, doctors });
  } catch (error) {
    res.status(500).json({ message: 'Server error' });
  }
});

// Get doctor by ID
app.get('/api/doctors/:id', async (req, res) => {
  try {
    const doctor = await User.findOne({ _id: req.params.id, role: 'doctor', isActive: true })
      .select('firstName lastName email phone specialization experience qualifications consultationFee availableDays availableTimeSlots address profilePicture');

    if (!doctor) {
      return res.status(404).json({ message: 'Doctor not found' });
    }

    // Get doctor's appointments
    const appointments = await Appointment.find({ doctor: doctor._id, status: 'scheduled' })
      .populate('patient', 'firstName lastName')
      .select('date time patient');

    res.json({ success: true, doctor, upcomingAppointments: appointments });
  } catch (error) {
    res.status(500).json({ message: 'Server error' });
  }
});

// ---------- PATIENT ROUTES ----------

// Get patient profile
app.get('/api/patients/profile', protect, async (req, res) => {
  try {
    const patient = await User.findById(req.user._id)
      .select('-password -resetPasswordToken -resetPasswordExpire');
    
    const appointments = await Appointment.find({ patient: req.user._id })
      .populate('doctor', 'firstName lastName specialization')
      .sort({ date: -1 })
      .limit(5);

    const medicalRecords = await MedicalRecord.find({ patient: req.user._id })
      .populate('doctor', 'firstName lastName')
      .sort({ date: -1 })
      .limit(5);

    res.json({
      success: true,
      patient,
      recentAppointments: appointments,
      recentMedicalRecords: medicalRecords
    });
  } catch (error) {
    res.status(500).json({ message: 'Server error' });
  }
});

// Update patient profile
app.put('/api/patients/profile', protect, async (req, res) => {
  try {
    const updates = req.body;
    delete updates.password; // Don't allow password update here
    delete updates.email; // Don't allow email update here
    delete updates.role; // Don't allow role update here

    const patient = await User.findByIdAndUpdate(
      req.user._id,
      updates,
      { new: true, runValidators: true }
    ).select('-password');

    res.json({ success: true, patient });
  } catch (error) {
    res.status(500).json({ message: 'Server error' });
  }
});

// ---------- MEDICAL RECORDS ----------

// Get patient medical records
app.get('/api/medical-records', protect, async (req, res) => {
  try {
    let query = {};
    if (req.user.role === 'patient') {
      query.patient = req.user._id;
    } else if (req.user.role === 'doctor') {
      query.doctor = req.user._id;
    }

    const records = await MedicalRecord.find(query)
      .populate('patient', 'firstName lastName')
      .populate('doctor', 'firstName lastName')
      .sort({ date: -1 });

    res.json({ success: true, count: records.length, records });
  } catch (error) {
    res.status(500).json({ message: 'Server error' });
  }
});

// Create medical record
app.post('/api/medical-records', protect, authorize('doctor', 'admin'), async (req, res) => {
  try {
    const { patientId, recordType, title, description, diagnosis, treatment, notes, isConfidential } = req.body;

    const record = await MedicalRecord.create({
      patient: patientId,
      doctor: req.user._id,
      recordType,
      title,
      description,
      diagnosis,
      treatment,
      notes,
      isConfidential: isConfidential || false
    });

    // Notify patient
    const patient = await User.findById(patientId);
    await sendEmail({
      to: patient.email,
      subject: 'New Medical Record Added',
      html: `
        <h1>Medical Record Updated</h1>
        <p>Dear ${patient.firstName},</p>
        <p>A new medical record has been added to your profile.</p>
        <p>Type: ${recordType}</p>
        <p>Title: ${title}</p>
        <p>Date: ${moment(record.createdAt).format('MMMM D, YYYY')}</p>
      `
    });

    res.status(201).json({ success: true, record });
  } catch (error) {
    res.status(500).json({ message: 'Server error' });
  }
});

// ---------- BILLING ROUTES ----------

// Get patient billing
app.get('/api/billing', protect, async (req, res) => {
  try {
    let query = {};
    if (req.user.role === 'patient') {
      query.patient = req.user._id;
    }

    const bills = await Billing.find(query)
      .populate('patient', 'firstName lastName email')
      .populate('appointment', 'date time')
      .sort({ createdAt: -1 });

    res.json({ success: true, count: bills.length, bills });
  } catch (error) {
    res.status(500).json({ message: 'Server error' });
  }
});

// Create bill
app.post('/api/billing', protect, authorize('admin', 'staff'), async (req, res) => {
  try {
    const { patientId, appointmentId, items, subtotal, tax, total, dueDate, notes } = req.body;

    const invoiceNumber = `INV-${Date.now()}-${Math.floor(Math.random() * 1000)}`;

    const bill = await Billing.create({
      patient: patientId,
      appointment: appointmentId,
      invoiceNumber,
      items,
      subtotal,
      tax: tax || 0,
      total: total || subtotal,
      dueDate,
      notes,
      status: 'pending'
    });

    // Send bill to patient
    const patient = await User.findById(patientId);
    await sendEmail({
      to: patient.email,
      subject: `Invoice #${invoiceNumber}`,
      html: `
        <h1>Invoice Generated</h1>
        <p>Dear ${patient.firstName},</p>
        <p>Your invoice #${invoiceNumber} has been generated.</p>
        <p>Total Amount: $${total}</p>
        <p>Due Date: ${moment(dueDate).format('MMMM D, YYYY')}</p>
        <p>Status: Pending</p>
      `
    });

    res.status(201).json({ success: true, bill });
  } catch (error) {
    res.status(500).json({ message: 'Server error' });
  }
});

// ============================================
// VIEW ROUTES
// ============================================

// Home page
app.get('/', (req, res) => {
  res.render('pages/index', { 
    title: 'Welcome to Our Hospital',
    page: 'home'
  });
});

// About page
app.get('/about', (req, res) => {
  res.render('pages/about', { 
    title: 'About Us',
    page: 'about'
  });
});

// Contact page
app.get('/contact', (req, res) => {
  res.render('pages/contact', { 
    title: 'Contact Us',
    page: 'contact'
  });
});

// Login page
app.get('/login', isNotAuthenticated, (req, res) => {
  res.render('pages/login', { 
    title: 'Login',
    page: 'login'
  });
});

// Register page
app.get('/register', isNotAuthenticated, (req, res) => {
  res.render('pages/register', { 
    title: 'Register',
    page: 'register'
  });
});

// Dashboard
app.get('/dashboard', isAuthenticated, async (req, res) => {
  try {
    let appointments = [];
    let stats = {};

    if (req.user.role === 'patient') {
      appointments = await Appointment.find({ patient: req.user._id })
        .populate('doctor', 'firstName lastName specialization')
        .sort({ date: -1 })
        .limit(10);

      stats.totalAppointments = await Appointment.countDocuments({ patient: req.user._id });
      stats.upcomingAppointments = await Appointment.countDocuments({ 
        patient: req.user._id,
        status: 'scheduled',
        date: { $gte: new Date() }
      });
    } else if (req.user.role === 'doctor') {
      appointments = await Appointment.find({ doctor: req.user._id })
        .populate('patient', 'firstName lastName')
        .sort({ date: -1 })
        .limit(10);

      stats.totalAppointments = await Appointment.countDocuments({ doctor: req.user._id });
      stats.upcomingAppointments = await Appointment.countDocuments({ 
        doctor: req.user._id,
        status: 'scheduled',
        date: { $gte: new Date() }
      });
    } else {
      // Admin dashboard
      stats.totalPatients = await User.countDocuments({ role: 'patient' });
      stats.totalDoctors = await User.countDocuments({ role: 'doctor' });
      stats.totalAppointments = await Appointment.countDocuments();
      stats.pendingAppointments = await Appointment.countDocuments({ status: 'scheduled' });
    }

    res.render('pages/dashboard', { 
      title: 'Dashboard',
      page: 'dashboard',
      user: req.user,
      appointments,
      stats
    });
  } catch (error) {
    res.status(500).send('Server error');
  }
});

// Doctors page (view)
app.get('/doctors', async (req, res) => {
  try {
    const doctors = await User.find({ role: 'doctor', isActive: true })
      .select('firstName lastName specialization profilePicture experience consultationFee');
    
    res.render('pages/doctors', {
      title: 'Our Doctors',
      page: 'doctors',
      doctors
    });
  } catch (error) {
    res.status(500).send('Server error');
  }
});

// Appointments page (view)
app.get('/appointments', isAuthenticated, async (req, res) => {
  try {
    let query = {};
    if (req.user.role === 'patient') {
      query.patient = req.user._id;
    } else if (req.user.role === 'doctor') {
      query.doctor = req.user._id;
    }

    const appointments = await Appointment.find(query)
      .populate('patient', 'firstName lastName')
      .populate('doctor', 'firstName lastName specialization')
      .sort({ date: -1 });

    res.render('pages/appointments', {
      title: 'Appointments',
      page: 'appointments',
      appointments,
      user: req.user
    });
  } catch (error) {
    res.status(500).send('Server error');
  }
});

// ============================================
// 404 ERROR HANDLING
// ============================================

app.use((req, res) => {
  res.status(404).render('pages/404', {
    title: 'Page Not Found',
    page: '404'
  });
});

// ============================================
// ERROR HANDLER MIDDLEWARE
// ============================================

app.use((err, req, res, next) => {
  console.error(err.stack);
  const status = err.status || 500;
  const message = err.message || 'Internal Server Error';
  
  if (req.xhr || req.path.startsWith('/api')) {
    res.status(status).json({ success: false, message });
  } else {
    res.status(status).render('pages/error', {
      title: 'Error',
      page: 'error',
      message,
      status
    });
  }
});

// ============================================
// CREATE VIEW FILES (Dynamic EJS Templates)
// ============================================

// This creates the views folder and files dynamically
const fs = require('fs');

const createViewFiles = () => {
  const viewsDir = path.join(__dirname, 'views');
  const pagesDir = path.join(viewsDir, 'pages');
  const partialsDir = path.join(viewsDir, 'partials');

  // Create directories if they don't exist
  [viewsDir, pagesDir, partialsDir].forEach(dir => {
    if (!fs.existsSync(dir)) {
      fs.mkdirSync(dir, { recursive: true });
    }
  });

  // Layout file
  fs.writeFileSync(path.join(viewsDir, 'layout.ejs'), `
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title><%= title %> - Hospital Management</title>
  <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.4.0/css/all.min.css">
  <link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/css/bootstrap.min.css">
  <style>
    body { padding-top: 70px; }
    .navbar-brand { font-weight: bold; font-size: 1.5rem; }
    .hero { background: linear-gradient(135deg, #667eea 0%, #764ba2 100%); color: white; padding: 100px 0; }
    .card { transition: transform 0.3s; }
    .card:hover { transform: translateY(-5px); box-shadow: 0 10px 20px rgba(0,0,0,0.1); }
    .footer { background: #343a40; color: white; padding: 30px 0; margin-top: 50px; }
    .dashboard-stat { text-align: center; padding: 20px; background: #f8f9fa; border-radius: 10px; margin-bottom: 20px; }
    .dashboard-stat h3 { margin: 0; font-size: 2rem; color: #667eea; }
    .appointment-card { border-left: 4px solid #667eea; margin-bottom: 15px; padding: 15px; background: white; border-radius: 5px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); }
    .status-scheduled { border-left-color: #ffc107; }
    .status-confirmed { border-left-color: #28a745; }
    .status-completed { border-left-color: #17a2b8; }
    .status-cancelled { border-left-color: #dc3545; }
    .doctor-card { text-align: center; padding: 20px; }
    .doctor-card img { width: 150px; height: 150px; border-radius: 50%; object-fit: cover; margin-bottom: 15px; }
  </style>
</head>
<body>
  <%- include('partials/header') %>
  <main>
    <%- body %>
  </main>
  <%- include('partials/footer') %>
  <script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/js/bootstrap.bundle.min.js"></script>
</body>
</html>
  `);

  // Header partial
  fs.writeFileSync(path.join(partialsDir, 'header.ejs'), `
<nav class="navbar navbar-expand-lg navbar-dark bg-dark fixed-top">
  <div class="container">
    <a class="navbar-brand" href="/">
      <i class="fas fa-hospital me-2"></i> Hospital
    </a>
    <button class="navbar-toggler" type="button" data-bs-toggle="collapse" data-bs-target="#navbarNav">
      <span class="navbar-toggler-icon"></span>
    </button>
    <div class="collapse navbar-collapse" id="navbarNav">
      <ul class="navbar-nav ms-auto">
        <li class="nav-item">
          <a class="nav-link <%= page === 'home' ? 'active' : '' %>" href="/">Home</a>
        </li>
        <li class="nav-item">
          <a class="nav-link <%= page === 'doctors' ? 'active' : '' %>" href="/doctors">Doctors</a>
        </li>
        <li class="nav-item">
          <a class="nav-link <%= page === 'about' ? 'active' : '' %>" href="/about">About</a>
        </li>
        <li class="nav-item">
          <a class="nav-link <%= page === 'contact' ? 'active' : '' %>" href="/contact">Contact</a>
        </li>
        <% if (user) { %>
          <li class="nav-item">
            <a class="nav-link <%= page === 'dashboard' ? 'active' : '' %>" href="/dashboard">
              <i class="fas fa-user me-1"></i> Dashboard
            </a>
          </li>
          <li class="nav-item">
            <a class="nav-link" href="/api/auth/logout">
              <i class="fas fa-sign-out-alt me-1"></i> Logout
            </a>
          </li>
        <% } else { %>
          <li class="nav-item">
            <a class="nav-link <%= page === 'login' ? 'active' : '' %>" href="/login">Login</a>
          </li>
          <li class="nav-item">
            <a class="nav-link <%= page === 'register' ? 'active' : '' %>" href="/register">Register</a>
          </li>
        <% } %>
      </ul>
    </div>
  </div>
</nav>
  `);

  // Footer partial
  fs.writeFileSync(path.join(partialsDir, 'footer.ejs'), `
<footer class="footer">
  <div class="container">
    <div class="row">
      <div class="col-md-4">
        <h5><i class="fas fa-hospital me-2"></i> Hospital</h5>
        <p>Providing quality healthcare services since 2024</p>
      </div>
      <div class="col-md-4">
        <h5>Quick Links</h5>
        <ul class="list-unstyled">
          <li><a href="/" class="text-white text-decoration-none">Home</a></li>
          <li><a href="/doctors" class="text-white text-decoration-none">Doctors</a></li>
          <li><a href="/about" class="text-white text-decoration-none">About</a></li>
          <li><a href="/contact" class="text-white text-decoration-none">Contact</a></li>
        </ul>
      </div>
      <div class="col-md-4">
        <h5>Contact</h5>
        <p><i class="fas fa-phone me-2"></i> +1 234 567 8900</p>
        <p><i class="fas fa-envelope me-2"></i> info@hospital.com</p>
        <p><i class="fas fa-map-marker-alt me-2"></i> 123 Medical Street, City</p>
      </div>
    </div>
    <hr class="bg-light">
    <div class="text-center">
      <p class="mb-0">&copy; 2024 Hospital Management System. All rights reserved.</p>
    </div>
  </div>
</footer>
  `);

  // Home page
  fs.writeFileSync(path.join(pagesDir, 'index.ejs'), `
<div class="hero">
  <div class="container text-center">
    <h1 class="display-3 fw-bold">Welcome to Our Hospital</h1>
    <p class="lead">Providing compassionate, high-quality healthcare services to our community.</p>
    <a href="/doctors" class="btn btn-light btn-lg mt-3">Find a Doctor</a>
  </div>
</div>
<div class="container mt-5">
  <div class="row">
    <div class="col-md-4">
      <div class="card text-center p-4">
        <i class="fas fa-user-md fa-3x text-primary mb-3"></i>
        <h3>Expert Doctors</h3>
        <p>Our team of experienced doctors provides personalized care.</p>
      </div>
    </div>
    <div class="col-md-4">
      <div class="card text-center p-4">
        <i class="fas fa-heartbeat fa-3x text-danger mb-3"></i>
        <h3>Quality Care</h3>
        <p>We use the latest medical technologies for better outcomes.</p>
      </div>
    </div>
    <div class="col-md-4">
      <div class="card text-center p-4">
        <i class="fas fa-clock fa-3x text-success mb-3"></i>
        <h3>24/7 Service</h3>
        <p>Emergency services available around the clock.</p>
      </div>
    </div>
  </div>
</div>
  `);

  // Login page
  fs.writeFileSync(path.join(pagesDir, 'login.ejs'), `
<div class="container mt-5">
  <div class="row justify-content-center">
    <div class="col-md-6">
      <div class="card shadow">
        <div class="card-body p-5">
          <h2 class="text-center mb-4">Login</h2>
          <form action="/api/auth/login" method="POST" id="loginForm">
            <div class="mb-3">
              <label for="email" class="form-label">Email</label>
              <input type="email" class="form-control" id="email" name="email" required>
            </div>
            <div class="mb-3">
              <label for="password" class="form-label">Password</label>
              <input type="password" class="form-control" id="password" name="password" required>
            </div>
            <button type="submit" class="btn btn-primary w-100">Login</button>
          </form>
          <div class="text-center mt-3">
            <p>Don't have an account? <a href="/register">Register here</a></p>
          </div>
        </div>
      </div>
    </div>
  </div>
</div>
  `);

  // Register page
  fs.writeFileSync(path.join(pagesDir, 'register.ejs'), `
<div class="container mt-5">
  <div class="row justify-content-center">
    <div class="col-md-8">
      <div class="card shadow">
        <div class="card-body p-5">
          <h2 class="text-center mb-4">Register</h2>
          <form action="/api/auth/register" method="POST" id="registerForm">
            <div class="row">
              <div class="col-md-6 mb-3">
                <label for="firstName" class="form-label">First Name</label>
                <input type="text" class="form-control" id="firstName" name="firstName" required>
              </div>
              <div class="col-md-6 mb-3">
                <label for="lastName" class="form-label">Last Name</label>
                <input type="text" class="form-control" id="lastName" name="lastName" required>
              </div>
            </div>
            <div class="mb-3">
              <label for="email" class="form-label">Email</label>
              <input type="email" class="form-control" id="email" name="email" required>
            </div>
            <div class="mb-3">
              <label for="phone" class="form-label">Phone Number</label>
              <input type="tel" class="form-control" id="phone" name="phone" required>
            </div>
            <div class="mb-3">
              <label for="password" class="form-label">Password</label>
              <input type="password" class="form-control" id="password" name="password" required>
            </div>
            <button type="submit" class="btn btn-primary w-100">Register</button>
          </form>
          <div class="text-center mt-3">
            <p>Already have an account? <a href="/login">Login here</a></p>
          </div>
        </div>
      </div>
    </div>
  </div>
</div>
  `);

  // Dashboard page
  fs.writeFileSync(path.join(pagesDir, 'dashboard.ejs'), `
<div class="container mt-4">
  <div class="row">
    <div class="col-12">
      <h2>Welcome, <%= user.firstName %> <%= user.lastName %>!</h2>
      <p class="text-muted">Role: <%= user.role.charAt(0).toUpperCase() + user.role.slice(1) %></p>
      <hr>
    </div>
  </div>
  
  <div class="row mb-4">
    <% if (stats.totalPatients !== undefined) { %>
      <div class="col-md-3">
        <div class="dashboard-stat">
          <h3><%= stats.totalPatients %></h3>
          <p>Total Patients</p>
        </div>
      </div>
      <div class="col-md-3">
        <div class="dashboard-stat">
          <h3><%= stats.totalDoctors %></h3>
          <p>Total Doctors</p>
        </div>
      </div>
      <div class="col-md-3">
        <div class="dashboard-stat">
          <h3><%= stats.totalAppointments %></h3>
          <p>Total Appointments</p>
        </div>
      </div>
      <div class="col-md-3">
        <div class="dashboard-stat">
          <h3><%= stats.pendingAppointments %></h3>
          <p>Pending Appointments</p>
        </div>
      </div>
    <% } else { %>
      <div class="col-md-4">
        <div class="dashboard-stat">
          <h3><%= stats.totalAppointments || 0 %></h3>
          <p>Total Appointments</p>
        </div>
      </div>
      <div class="col-md-4">
        <div class="dashboard-stat">
          <h3><%= stats.upcomingAppointments || 0 %></h3>
          <p>Upcoming Appointments</p>
        </div>
      </div>
      <div class="col-md-4">
        <div class="dashboard-stat">
          <h3><%= user.role === 'patient' ? 'Patient' : 'Doctor' %></h3>
          <p>Your Role</p>
        </div>
      </div>
    <% } %>
  </div>

  <div class="row">
    <div class="col-md-8">
      <h4>Recent Appointments</h4>
      <% if (appointments && appointments.length > 0) { %>
        <% appointments.forEach(apt => { %>
          <div class="appointment-card status-<%= apt.status %>">
            <div class="d-flex justify-content-between">
              <div>
                <strong><%= moment(apt.date).format('MMMM D, YYYY') %></strong> at <%= apt.time %>
                <br>
                <small>
                  <% if (user.role === 'patient') { %>
                    Dr. <%= apt.doctor.firstName %> <%= apt.doctor.lastName %> 
                    (<%= apt.doctor.specialization || 'General' %>)
                  <% } else if (user.role === 'doctor') { %>
                    Patient: <%= apt.patient.firstName %> <%= apt.patient.lastName %>
                  <% } else { %>
                    Patient: <%= apt.patient.firstName %> <%= apt.patient.lastName %>
                    <br>Doctor: <%= apt.doctor.firstName %> <%= apt.doctor.lastName %>
                  <% } %>
                </small>
              </div>
              <div>
                <span class="badge bg-<%= apt.status === 'scheduled' ? 'warning' : 
                               apt.status === 'confirmed' ? 'primary' :
                               apt.status === 'completed' ? 'success' :
                               apt.status === 'cancelled' ? 'danger' : 'secondary' %>">
                  <%= apt.status.toUpperCase() %>
                </span>
              </div>
            </div>
          </div>
        <% }) %>
      <% } else { %>
        <p class="text-muted">No appointments found.</p>
      <% } %>
    </div>
    <div class="col-md-4">
      <div class="card">
        <div class="card-body">
          <h5>Quick Actions</h5>
          <div class="d-grid gap-2">
            <a href="/appointments" class="btn btn-primary">View All Appointments</a>
            <a href="/doctors" class="btn btn-outline-primary">Find Doctors</a>
            <a href="/api/auth/logout" class="btn btn-outline-danger">Logout</a>
          </div>
        </div>
      </div>
    </div>
  </div>
</div>
  `);

  // Appointments page
  fs.writeFileSync(path.join(pagesDir, 'appointments.ejs'), `
<div class="container mt-4">
  <div class="row">
    <div class="col-12">
      <h2>My Appointments</h2>
      <hr>
    </div>
  </div>
  
  <% if (appointments && appointments.length > 0) { %>
    <div class="row">
      <div class="col-12">
        <div class="table-responsive">
          <table class="table table-striped">
            <thead>
              <tr>
                <th>Date</th>
                <th>Time</th>
                <th>Patient</th>
                <th>Doctor</th>
                <th>Status</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              <% appointments.forEach(apt => { %>
                <tr>
                  <td><%= moment(apt.date).format('MMMM D, YYYY') %></td>
                  <td><%= apt.time %></td>
                  <td><%= apt.patient.firstName %> <%= apt.patient.lastName %></td>
                  <td>Dr. <%= apt.doctor.firstName %> <%= apt.doctor.lastName %></td>
                  <td>
                    <span class="badge bg-<%= apt.status === 'scheduled' ? 'warning' : 
                                   apt.status === 'confirmed' ? 'primary' :
                                   apt.status === 'completed' ? 'success' :
                                   apt.status === 'cancelled' ? 'danger' : 'secondary' %>">
                      <%= apt.status.toUpperCase() %>
                    </span>
                  </td>
                  <td>
                    <% if (apt.status === 'scheduled' || apt.status === 'confirmed') { %>
                      <button class="btn btn-sm btn-danger" onclick="cancelAppointment('<%= apt._id %>')">
                        Cancel
                      </button>
                    <% } %>
                  </td>
                </tr>
              <% }) %>
            </tbody>
          </table>
        </div>
      </div>
    </div>
  <% } else { %>
    <div class="row">
      <div class="col-12 text-center">
        <p class="text-muted">No appointments found.</p>
        <a href="/doctors" class="btn btn-primary">Book an Appointment</a>
      </div>
    </div>
  <% } %>
</div>

<script>
function cancelAppointment(id) {
  if (confirm('Are you sure you want to cancel this appointment?')) {
    fetch('/api/appointments/' + id, {
      method: 'PUT',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': 'Bearer ' + localStorage.getItem('token')
      },
      body: JSON.stringify({ status: 'cancelled' })
    })
    .then(response => response.json())
    .then(data => {
      if (data.success) {
        location.reload();
      }
    })
    .catch(error => console.error('Error:', error));
  }
}
</script>
  `);

  // Doctors page
  fs.writeFileSync(path.join(pagesDir, 'doctors.ejs'), `
<div class="container mt-4">
  <div class="row">
    <div class="col-12 text-center mb-4">
      <h2>Our Expert Doctors</h2>
      <p class="text-muted">Meet our team of highly qualified medical professionals</p>
    </div>
  </div>
  
  <div class="row">
    <% if (doctors && doctors.length > 0) { %>
      <% doctors.forEach(doctor => { %>
        <div class="col-md-4 mb-4">
          <div class="card doctor-card h-100">
            <img src="/images/default-avatar.png" alt="<%= doctor.firstName %>" class="mx-auto d-block">
            <h5>Dr. <%= doctor.firstName %> <%= doctor.lastName %></h5>
            <p class="text-muted"><%= doctor.specialization || 'General Practitioner' %></p>
            <p><i class="fas fa-star text-warning"></i> <%= doctor.experience || 0 %> years experience</p>
            <p><i class="fas fa-dollar-sign text-success"></i> $<%= doctor.consultationFee || 100 %> consultation fee</p>
            <a href="/appointments" class="btn btn-primary">Book Appointment</a>
          </div>
        </div>
      <% }) %>
    <% } else { %>
      <div class="col-12 text-center">
        <p class="text-muted">No doctors available at the moment.</p>
      </div>
    <% } %>
  </div>
</div>
  `);

  // About page
  fs.writeFileSync(path.join(pagesDir, 'about.ejs'), `
<div class="container mt-5">
  <div class="row">
    <div class="col-12 text-center">
      <h2>About Our Hospital</h2>
      <p class="lead">Committed to excellence in healthcare since 2024</p>
      <hr class="w-50 mx-auto">
    </div>
  </div>
  <div class="row mt-4">
    <div class="col-md-6">
      <h4>Our Mission</h4>
      <p>To provide exceptional, compassionate healthcare services to our community, 
      utilizing the latest medical technologies and evidence-based practices.</p>
      <h4>Our Vision</h4>
      <p>To be the leading healthcare provider recognized for excellence in patient 
      care, medical education, and research.</p>
    </div>
    <div class="col-md-6">
      <h4>Our Values</h4>
      <ul>
        <li><strong>Patient-Centered:</strong> Putting patients first in everything we do</li>
        <li><strong>Excellence:</strong> Striving for the highest quality in care</li>
        <li><strong>Compassion:</strong> Treating every patient with dignity and respect</li>
        <li><strong>Innovation:</strong> Embracing new technologies and treatments</li>
        <li><strong>Integrity:</strong> Maintaining the highest ethical standards</li>
      </ul>
    </div>
  </div>
</div>
  `);

  // Contact page
  fs.writeFileSync(path.join(pagesDir, 'contact.ejs'), `
<div class="container mt-5">
  <div class="row">
    <div class="col-12 text-center">
      <h2>Contact Us</h2>
      <p class="lead">We're here to help. Reach out to us anytime.</p>
      <hr class="w-50 mx-auto">
    </div>
  </div>
  <div class="row mt-4">
    <div class="col-md-6">
      <h4><i class="fas fa-map-marker-alt text-primary me-2"></i> Visit Us</h4>
      <p>123 Medical Street<br>Healthcare District<br>City, State 12345</p>
      
      <h4><i class="fas fa-phone text-primary me-2"></i> Call Us</h4>
      <p>Main: +1 234 567 8900<br>Emergency: +1 234 567 8999</p>
      
      <h4><i class="fas fa-envelope text-primary me-2"></i> Email Us</h4>
      <p>info@hospital.com<br>support@hospital.com</p>
      
      <h4><i class="fas fa-clock text-primary me-2"></i> Hours</h4>
      <p>Monday - Friday: 8:00 AM - 8:00 PM<br>Saturday - Sunday: 9:00 AM - 5:00 PM</p>
    </div>
    <div class="col-md-6">
      <div class="card shadow">
        <div class="card-body">
          <h4>Send a Message</h4>
          <form id="contactForm">
            <div class="mb-3">
              <input type="text" class="form-control" placeholder="Your Name" required>
            </div>
            <div class="mb-3">
              <input type="email" class="form-control" placeholder="Your Email" required>
            </div>
            <div class="mb-3">
              <input type="text" class="form-control" placeholder="Subject" required>
            </div>
            <div class="mb-3">
              <textarea class="form-control" rows="4" placeholder="Message" required></textarea>
            </div>
            <button type="submit" class="btn btn-primary w-100">Send Message</button>
          </form>
        </div>
      </div>
    </div>
  </div>
</div>
  `);

  // 404 page
  fs.writeFileSync(path.join(pagesDir, '404.ejs'), `
<div class="container mt-5">
  <div class="row justify-content-center">
    <div class="col-md-6 text-center">
      <h1 class="display-1 text-muted">404</h1>
      <h2 class="mb-3">Page Not Found</h2>
      <p class="text-muted">The page you're looking for doesn't exist or has been moved.</p>
      <a href="/" class="btn btn-primary">Go Home</a>
    </div>
  </div>
</div>
  `);

  // Error page
  fs.writeFileSync(path.join(pagesDir, 'error.ejs'), `
<div class="container mt-5">
  <div class="row justify-content-center">
    <div class="col-md-6 text-center">
      <h1 class="display-1 text-danger">Error</h1>
      <h2 class="mb-3">Something went wrong</h2>
      <p class="text-muted"><%= message || 'An unexpected error occurred' %></p>
      <a href="/" class="btn btn-primary">Go Home</a>
    </div>
  </div>
</div>
  `);

  console.log('View files created successfully!');
};

// Create views directory and files
if (!fs.existsSync(path.join(__dirname, 'views'))) {
  createViewFiles();
}

// Create public/uploads directory
const uploadsDir = path.join(__dirname, 'public', 'uploads');
if (!fs.existsSync(uploadsDir)) {
  fs.mkdirSync(uploadsDir, { recursive: true });
}

// Create public/images directory
const imagesDir = path.join(__dirname, 'public', 'images');
if (!fs.existsSync(imagesDir)) {
  fs.mkdirSync(imagesDir, { recursive: true });
  // Create default avatar
  fs.writeFileSync(path.join(imagesDir, 'default-avatar.png'), '');
}

// ============================================
// DATABASE CONNECTION & SERVER START
// ============================================

// Connect to MongoDB
const connectDB = async () => {
  try {
    const conn = await mongoose.connect(process.env.MONGODB_URI || 'mongodb://localhost:27017/hospital_db', {
      useNewUrlParser: true,
      useUnifiedTopology: true,
    });
    console.log(`✅ MongoDB Connected: ${conn.connection.host}`);
    
    // Create default admin if not exists
    const adminExists = await User.findOne({ email: 'admin@hospital.com' });
    if (!adminExists) {
      await User.create({
        firstName: 'Admin',
        lastName: 'User',
        email: 'admin@hospital.com',
        password: 'admin123',
        role: 'admin',
        phone: '1234567890',
        isActive: true,
      });
      console.log('✅ Default admin user created: admin@hospital.com / admin123');
    }
    
  } catch (error) {
    console.error(`❌ MongoDB connection error: ${error.message}`);
    process.exit(1);
  }
};

// Start server
const PORT = process.env.PORT || 5000;

connectDB().then(() => {
  app.listen(PORT, () => {
    console.log(`🚀 Server running on http://localhost:${PORT}`);
    console.log(`📧 Admin: admin@hospital.com / admin123`);
    console.log(`📁 Environment: ${process.env.NODE_ENV || 'development'}`);
  });
});

// Handle unhandled rejections
process.on('unhandledRejection', (err) => {
  console.error(`❌ Unhandled Rejection: ${err.message}`);
  process.exit(1);
});

// Handle uncaught exceptions
process.on('uncaughtException', (err) => {
  console.error(`❌ Uncaught Exception: ${err.message}`);
  process.exit(1);
});

module.exports = app;
