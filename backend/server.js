require("dotenv").config();

const express = require("express");
const cors = require("cors");
const bcrypt = require("bcrypt");
const jwt = require("jsonwebtoken");
const db = require("./db");

const app = express();
app.use(express.json());
app.use(cors());

const JWT_EXPIRES_IN = "1h";
const APPROVED_STATUS = "approved";

const asyncHandler = (handler) => (req, res, next) => {
    Promise.resolve(handler(req, res, next)).catch(next);
};

const query = async (sql, params = []) => {
    const [rows] = await db.promise().query(sql, params);
    return rows;
};

const withTransaction = async (work) => {
    const connection = await db.promise().getConnection();

    try {
        await connection.beginTransaction();
        const result = await work(connection);
        await connection.commit();
        return result;
    } catch (error) {
        try {
            await connection.rollback();
        } catch (rollbackError) {
            console.error("Transaction rollback failed:", rollbackError.message);
        }

        throw error;
    } finally {
        connection.release();
    }
};

const createHttpError = (statusCode, message) => {
    const error = new Error(message);
    error.statusCode = statusCode;
    return error;
};

const trimString = (value) => {
    return typeof value === "string" ? value.trim() : "";
};

const getMissingFields = (body, requiredFields) => {
    return requiredFields.filter((field) => {
        const value = body[field];
        return value === undefined || value === null || String(value).trim() === "";
    });
};

const isVvceEmail = (email) => {
    return /^[^\s@]+@vvce\.ac\.in$/i.test(email);
};

const validatePassword = (password) => {
    if (typeof password !== "string" || password.trim() === "") {
        return "Password is required";
    }

    if (password.length < 6) {
        return "Password must be at least 6 characters";
    }

    return null;
};

const parsePositiveId = (value) => {
    const rawValue = value === undefined || value === null ? "" : String(value).trim();

    if (!/^\d+$/.test(rawValue)) {
        return null;
    }

    const parsedValue = Number(rawValue);
    return Number.isSafeInteger(parsedValue) && parsedValue > 0 ? parsedValue : null;
};

const parseSemester = (value) => {
    const semester = Number(value);
    return Number.isInteger(semester) && semester >= 1 && semester <= 8 ? semester : null;
};

const parseOptionalYear = (value) => {
    if (value === undefined || value === null || String(value).trim() === "") {
        return null;
    }

    const year = Number(value);
    const currentYear = new Date().getFullYear();
    return Number.isInteger(year) && year >= 2000 && year <= currentYear + 1 ? year : null;
};

const isValidDateOnly = (value) => {
    const dateText = value === undefined || value === null ? "" : String(value).trim();
    const match = dateText.match(/^(\d{4})-(\d{2})-(\d{2})$/);

    if (!match) {
        return false;
    }

    const year = Number(match[1]);
    const month = Number(match[2]);
    const day = Number(match[3]);
    const parsedDate = new Date(`${dateText}T00:00:00Z`);

    return (
        parsedDate.getUTCFullYear() === year &&
        parsedDate.getUTCMonth() + 1 === month &&
        parsedDate.getUTCDate() === day
    );
};

const createTokenIfConfigured = (payload) => {
    if (!process.env.JWT_SECRET) {
        return null;
    }

    return jwt.sign(payload, process.env.JWT_SECRET, { expiresIn: JWT_EXPIRES_IN });
};

const verifyToken = (req, res, next) => {
    const authHeader = req.headers.authorization;

    if (!process.env.JWT_SECRET) {
        return res.status(500).json({ message: "Server authentication is not configured" });
    }

    if (!authHeader || typeof authHeader !== "string") {
        return res.status(401).json({ message: "Authorization token is required" });
    }

    const [scheme, token] = authHeader.trim().split(/\s+/);

    if (scheme !== "Bearer" || !token) {
        return res.status(401).json({ message: "Authorization token is required" });
    }

    try {
        req.user = jwt.verify(token, process.env.JWT_SECRET);
        return next();
    } catch (error) {
        console.error("JWT verification error:", error.message);
        return res.status(403).json({ message: "Invalid or expired token" });
    }
};

const requireStudent = (req, res, next) => {
    if (!req.user || req.user.role !== "student") {
        return res.status(403).json({ message: "Student access required" });
    }

    return next();
};

const requireTeacher = (req, res, next) => {
    if (!req.user || req.user.role !== "teacher") {
        return res.status(403).json({ message: "Teacher access required" });
    }

    return next();
};

const getDuplicateRegistrationMessage = (error) => {
    if (error.code !== "ER_DUP_ENTRY") {
        return null;
    }

    const duplicateField = `${error.message || ""} ${error.sqlMessage || ""}`.toLowerCase();

    if (duplicateField.includes("teacher_code")) return "Teacher code is already registered";
    if (duplicateField.includes("login_id")) return "Login ID is already registered";
    if (duplicateField.includes("email")) return "Email is already registered";
    if (duplicateField.includes("usn")) return "USN is already registered";
    if (duplicateField.includes("user_id")) return "User account is already linked to a profile";

    return "Registration value is already in use";
};

const validateStudentRegistration = (body) => {
    const data = body || {};
    const missingFields = getMissingFields(data, [
        "full_name",
        "usn",
        "email",
        "password",
        "branch",
        "semester",
        "section"
    ]);

    if (missingFields.length > 0) {
        return { error: `Missing required fields: ${missingFields.join(", ")}` };
    }

    const fullName = trimString(data.full_name);
    const usn = trimString(data.usn).toUpperCase();
    const email = trimString(data.email).toLowerCase();
    const phone = data.phone === undefined || data.phone === null ? null : String(data.phone).trim() || null;
    const branch = trimString(data.branch);
    const semester = parseSemester(data.semester);
    const section = trimString(data.section).toUpperCase();
    const joiningYear = parseOptionalYear(data.joining_year);
    const passwordError = validatePassword(data.password);

    if (!fullName) return { error: "full_name is required" };
    if (!usn) return { error: "usn is required" };
    if (!email) return { error: "email is required" };
    if (!isVvceEmail(email)) return { error: "Only VVCE emails ending with @vvce.ac.in are allowed" };
    if (passwordError) return { error: passwordError };
    if (!branch) return { error: "branch is required" };
    if (!semester) return { error: "Semester must be a number between 1 and 8" };
    if (!section) return { error: "section is required" };
    if (data.joining_year !== undefined && data.joining_year !== null && String(data.joining_year).trim() !== "" && !joiningYear) {
        return { error: "joining_year must be a valid year" };
    }

    return {
        full_name: fullName,
        usn,
        email,
        phone,
        password: data.password,
        branch,
        semester,
        section,
        joining_year: joiningYear
    };
};

const validateTeacherRegistration = (body) => {
    const data = body || {};
    const missingFields = getMissingFields(data, ["full_name", "email", "password", "branch"]);

    if (missingFields.length > 0) {
        return { error: `Missing required fields: ${missingFields.join(", ")}` };
    }

    const fullName = trimString(data.full_name);
    const email = trimString(data.email).toLowerCase();
    const phone = data.phone === undefined || data.phone === null ? null : String(data.phone).trim() || null;
    const branch = trimString(data.branch);
    const designation = trimString(data.designation) || null;
    const teacherCode = trimString(data.teacher_code) || null;
    const passwordError = validatePassword(data.password);

    if (!fullName) return { error: "full_name is required" };
    if (!email) return { error: "email is required" };
    if (!isVvceEmail(email)) return { error: "Only VVCE emails ending with @vvce.ac.in are allowed" };
    if (passwordError) return { error: passwordError };
    if (!branch) return { error: "branch is required" };

    return {
        full_name: fullName,
        email,
        phone,
        password: data.password,
        branch,
        designation,
        teacher_code: teacherCode
    };
};

const validateLoginData = (body) => {
    const data = body || {};
    const loginId = trimString(data.login_id || data.username || data.identifier);
    const email = trimString(data.email).toLowerCase();

    if (!loginId && !email) {
        return { error: "login_id or email is required" };
    }

    if (typeof data.password !== "string" || data.password.trim() === "") {
        return { error: "Password is required" };
    }

    return {
        login_id: loginId || null,
        email: email || null,
        password: data.password
    };
};

const validateStudentActivity = (body) => {
    const data = body || {};
    const hasActivityId = data.activity_id !== undefined && data.activity_id !== null && String(data.activity_id).trim() !== "";
    const activityId = hasActivityId ? parsePositiveId(data.activity_id) : null;
    const customActivityName = trimString(data.custom_activity_name || data.activity_name) || null;
    const activityDate = data.activity_date === undefined || data.activity_date === null ? "" : String(data.activity_date).trim();
    const rawPoints = data.points_awarded !== undefined ? data.points_awarded : data.points;
    const remarks = data.remarks === undefined || data.remarks === null ? null : String(data.remarks).trim() || null;

    if (hasActivityId && !activityId) {
        return { error: "activity_id must be a valid positive integer" };
    }

    if (!activityId && !customActivityName) {
        return { error: "activity_id or custom_activity_name is required" };
    }

    if (!activityDate) {
        return { error: "activity_date is required" };
    }

    if (!isValidDateOnly(activityDate)) {
        return { error: "activity_date must be a valid date in YYYY-MM-DD format" };
    }

    if (rawPoints === undefined || rawPoints === null || String(rawPoints).trim() === "") {
        return { error: "points_awarded is required" };
    }

    const pointsAwarded = Number(rawPoints);

    if (!Number.isSafeInteger(pointsAwarded) || pointsAwarded < 0) {
        return { error: "points_awarded must be a non-negative integer" };
    }

    return {
        activity_id: activityId,
        custom_activity_name: customActivityName,
        activity_date: activityDate,
        points_awarded: pointsAwarded,
        remarks
    };
};

const findBranchByIdentifier = async (connection, branch) => {
    const [branches] = await connection.query(
        `
            SELECT branch_id, branch_code, branch_name
            FROM branches
            WHERE LOWER(branch_code) = LOWER(?) OR LOWER(branch_name) = LOWER(?)
            LIMIT 1
        `,
        [branch, branch]
    );

    return branches[0] || null;
};

const getStudentById = async (studentId) => {
    const rows = await query(
        `
            SELECT
                s.student_id,
                s.user_id,
                ua.login_id,
                ua.email,
                s.usn,
                s.full_name,
                s.phone,
                b.branch_id,
                b.branch_code,
                b.branch_name,
                b.branch_code AS branch,
                s.semester,
                s.section,
                s.joining_year,
                s.total_points,
                s.created_at,
                s.updated_at
            FROM students s
            INNER JOIN user_accounts ua ON ua.user_id = s.user_id
            INNER JOIN branches b ON b.branch_id = s.branch_id
            WHERE s.student_id = ?
            LIMIT 1
        `,
        [studentId]
    );

    return rows[0] || null;
};

const getStudentActivities = async (studentId) => {
    return query(
        `
            SELECT
                sa.student_activity_id,
                sa.activity_id,
                sa.activity_id AS master_activity_id,
                COALESCE(a.activity_name, sa.custom_activity_name) AS activity_name,
                a.activity_name AS predefined_activity_name,
                sa.custom_activity_name,
                c.category_id,
                c.category_name,
                sa.activity_date,
                sa.points_awarded,
                sa.points_awarded AS points,
                sa.status,
                sa.remarks,
                sa.submitted_at,
                sa.verified_by_teacher_id,
                sa.verified_at
            FROM student_activities sa
            LEFT JOIN activities a ON a.activity_id = sa.activity_id
            LEFT JOIN activity_categories c ON c.category_id = a.category_id
            WHERE sa.student_id = ?
            ORDER BY sa.submitted_at DESC
        `,
        [studentId]
    );
};

const recalculateStudentTotalPoints = async (connection, studentId) => {
    const [totals] = await connection.query(
        `
            SELECT COALESCE(SUM(points_awarded), 0) AS total_points
            FROM student_activities
            WHERE student_id = ? AND status = ?
        `,
        [studentId, APPROVED_STATUS]
    );
    const totalPoints = Number(totals[0]?.total_points || 0);

    await connection.query(
        "UPDATE students SET total_points = ? WHERE student_id = ?",
        [totalPoints, studentId]
    );

    return totalPoints;
};

const buildStudentDashboard = async (studentId) => {
    const student = await getStudentById(studentId);

    if (!student) {
        throw createHttpError(404, "Student not found");
    }

    const activities = await getStudentActivities(studentId);

    return {
        student,
        summary: {
            total_points: student.total_points || 0,
            total_activities: activities.length,
            approved_activities: activities.filter((activity) => activity.status === APPROVED_STATUS).length
        },
        activities
    };
};

const getStudents = async (filters = {}) => {
    const where = [];
    const params = [];

    if (filters.branch) {
        where.push("(LOWER(b.branch_code) = LOWER(?) OR LOWER(b.branch_name) = LOWER(?))");
        params.push(filters.branch, filters.branch);
    }

    if (filters.semester) {
        const semester = parseSemester(filters.semester);
        if (!semester) {
            throw createHttpError(400, "semester must be a number between 1 and 8");
        }

        where.push("s.semester = ?");
        params.push(semester);
    }

    if (filters.section) {
        where.push("LOWER(s.section) = LOWER(?)");
        params.push(filters.section);
    }

    const whereSql = where.length > 0 ? `WHERE ${where.join(" AND ")}` : "";

    return query(
        `
            SELECT
                s.student_id,
                s.full_name,
                s.usn,
                b.branch_code,
                b.branch_name,
                b.branch_code AS branch,
                s.semester,
                s.section,
                s.total_points
            FROM students s
            INNER JOIN branches b ON b.branch_id = s.branch_id
            ${whereSql}
            ORDER BY b.branch_code ASC, s.semester ASC, s.section ASC, s.full_name ASC
        `,
        params
    );
};

const registerStudent = asyncHandler(async (req, res) => {
    const studentData = validateStudentRegistration(req.body);

    if (studentData.error) {
        return res.status(400).json({ message: studentData.error });
    }

    const hashedPassword = await bcrypt.hash(studentData.password, 10);

    const student = await withTransaction(async (connection) => {
        const branch = await findBranchByIdentifier(connection, studentData.branch);

        if (!branch) {
            throw createHttpError(400, "Branch not found");
        }

        const [userResult] = await connection.query(
            `
                INSERT INTO user_accounts
                    (login_id, email, password_hash, role, is_email_verified, account_status)
                VALUES (?, ?, ?, 'student', FALSE, 'active')
            `,
            [studentData.usn, studentData.email, hashedPassword]
        );

        const userId = userResult.insertId;
        const [studentResult] = await connection.query(
            `
                INSERT INTO students
                    (user_id, usn, full_name, phone, branch_id, semester, section, joining_year)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            `,
            [
                userId,
                studentData.usn,
                studentData.full_name,
                studentData.phone,
                branch.branch_id,
                studentData.semester,
                studentData.section,
                studentData.joining_year
            ]
        );

        return {
            student_id: studentResult.insertId,
            user_id: userId,
            login_id: studentData.usn,
            email: studentData.email,
            usn: studentData.usn,
            full_name: studentData.full_name,
            phone: studentData.phone,
            branch_id: branch.branch_id,
            branch_code: branch.branch_code,
            branch_name: branch.branch_name,
            branch: branch.branch_code,
            semester: studentData.semester,
            section: studentData.section,
            total_points: 0
        };
    });

    return res.status(201).json({
        message: "Student Registered Successfully",
        student
    });
});

const registerTeacher = asyncHandler(async (req, res) => {
    const teacherData = validateTeacherRegistration(req.body);

    if (teacherData.error) {
        return res.status(400).json({ message: teacherData.error });
    }

    const hashedPassword = await bcrypt.hash(teacherData.password, 10);

    const teacher = await withTransaction(async (connection) => {
        const branch = await findBranchByIdentifier(connection, teacherData.branch);

        if (!branch) {
            throw createHttpError(400, "Branch not found");
        }

        const loginId = teacherData.teacher_code || teacherData.email;
        const [userResult] = await connection.query(
            `
                INSERT INTO user_accounts
                    (login_id, email, password_hash, role, is_email_verified, account_status)
                VALUES (?, ?, ?, 'teacher', FALSE, 'active')
            `,
            [loginId, teacherData.email, hashedPassword]
        );

        const userId = userResult.insertId;
        const [teacherResult] = await connection.query(
            `
                INSERT INTO teachers
                    (user_id, teacher_code, full_name, phone, branch_id, designation)
                VALUES (?, ?, ?, ?, ?, ?)
            `,
            [
                userId,
                teacherData.teacher_code,
                teacherData.full_name,
                teacherData.phone,
                branch.branch_id,
                teacherData.designation
            ]
        );

        return {
            teacher_id: teacherResult.insertId,
            user_id: userId,
            login_id: loginId,
            email: teacherData.email,
            teacher_code: teacherData.teacher_code,
            full_name: teacherData.full_name,
            phone: teacherData.phone,
            branch_id: branch.branch_id,
            branch_code: branch.branch_code,
            branch_name: branch.branch_name,
            branch: branch.branch_code,
            designation: teacherData.designation
        };
    });

    return res.status(201).json({
        message: "Teacher Registered Successfully",
        teacher
    });
});

const login = async (req, res, expectedRole = null) => {
    const loginData = validateLoginData(req.body);

    if (loginData.error) {
        return res.status(400).json({ message: loginData.error });
    }

    const identifier = loginData.login_id || loginData.email;
    const emailIdentifier = loginData.email || loginData.login_id;
    const users = await query(
        `
            SELECT
                ua.user_id,
                ua.login_id,
                ua.email,
                ua.password_hash,
                ua.role,
                ua.account_status,
                s.student_id,
                s.usn,
                s.full_name AS student_full_name,
                s.phone AS student_phone,
                s.semester,
                s.section,
                s.joining_year,
                s.total_points,
                sb.branch_id AS student_branch_id,
                sb.branch_code AS student_branch_code,
                sb.branch_name AS student_branch_name,
                t.teacher_id,
                t.teacher_code,
                t.full_name AS teacher_full_name,
                t.phone AS teacher_phone,
                t.designation,
                tb.branch_id AS teacher_branch_id,
                tb.branch_code AS teacher_branch_code,
                tb.branch_name AS teacher_branch_name
            FROM user_accounts ua
            LEFT JOIN students s ON s.user_id = ua.user_id
            LEFT JOIN branches sb ON sb.branch_id = s.branch_id
            LEFT JOIN teachers t ON t.user_id = ua.user_id
            LEFT JOIN branches tb ON tb.branch_id = t.branch_id
            WHERE ua.login_id = ? OR ua.email = ?
            LIMIT 1
        `,
        [identifier, emailIdentifier]
    );

    if (users.length === 0) {
        return res.status(401).json({ message: "Invalid login_id/email or password" });
    }

    const user = users[0];

    if (expectedRole && user.role !== expectedRole) {
        return res.status(403).json({ message: `${expectedRole} login required` });
    }

    if (user.account_status !== "active") {
        return res.status(403).json({ message: `Account is ${user.account_status}` });
    }

    const passwordMatches = await bcrypt.compare(loginData.password, user.password_hash);

    if (!passwordMatches) {
        return res.status(401).json({ message: "Invalid login_id/email or password" });
    }

    const response = {
        message: "Login Successful",
        role: user.role,
        token: null,
        user: {
            user_id: user.user_id,
            login_id: user.login_id,
            email: user.email,
            role: user.role,
            account_status: user.account_status
        }
    };

    let profileId = user.user_id;

    if (user.role === "student") {
        if (!user.student_id) {
            throw createHttpError(500, "Student profile is missing for this user");
        }

        profileId = user.student_id;
        response.student = {
            student_id: user.student_id,
            user_id: user.user_id,
            login_id: user.login_id,
            email: user.email,
            usn: user.usn,
            full_name: user.student_full_name,
            phone: user.student_phone,
            branch_id: user.student_branch_id,
            branch_code: user.student_branch_code,
            branch_name: user.student_branch_name,
            branch: user.student_branch_code,
            semester: user.semester,
            section: user.section,
            joining_year: user.joining_year,
            total_points: user.total_points || 0
        };
    }

    if (user.role === "teacher") {
        if (!user.teacher_id) {
            throw createHttpError(500, "Teacher profile is missing for this user");
        }

        profileId = user.teacher_id;
        response.teacher = {
            teacher_id: user.teacher_id,
            user_id: user.user_id,
            login_id: user.login_id,
            email: user.email,
            teacher_code: user.teacher_code,
            full_name: user.teacher_full_name,
            phone: user.teacher_phone,
            branch_id: user.teacher_branch_id,
            branch_code: user.teacher_branch_code,
            branch_name: user.teacher_branch_name,
            branch: user.teacher_branch_code,
            designation: user.designation
        };
    }

    response.token = createTokenIfConfigured({
        id: profileId,
        user_id: user.user_id,
        login_id: user.login_id,
        email: user.email,
        role: user.role
    });

    return res.json(response);
};

const loginHandler = asyncHandler(async (req, res) => {
    return login(req, res);
});

const teacherLoginHandler = asyncHandler(async (req, res) => {
    return login(req, res, "teacher");
});

const getStudentDashboardHandler = asyncHandler(async (req, res) => {
    const studentId = parsePositiveId(req.params.studentId);

    if (!studentId) {
        return res.status(400).json({ message: "Valid student ID is required" });
    }

    const dashboard = await buildStudentDashboard(studentId);
    return res.json(dashboard);
});

const getAuthenticatedStudentDashboardHandler = asyncHandler(async (req, res) => {
    const dashboard = await buildStudentDashboard(req.user.id);
    return res.json(dashboard);
});

const getStudentProfileHandler = asyncHandler(async (req, res) => {
    const studentId = parsePositiveId(req.params.id);

    if (!studentId) {
        return res.status(400).json({ message: "Valid student ID is required" });
    }

    const student = await getStudentById(studentId);

    if (!student) {
        return res.status(404).json({ message: "Student not found" });
    }

    return res.json(student);
});

const addStudentActivity = async (studentId, activityData) => {
    return withTransaction(async (connection) => {
        const [students] = await connection.query(
            "SELECT student_id FROM students WHERE student_id = ? FOR UPDATE",
            [studentId]
        );

        if (students.length === 0) {
            throw createHttpError(404, "Student not found");
        }

        if (activityData.activity_id) {
            const [activities] = await connection.query(
                "SELECT activity_id FROM activities WHERE activity_id = ? LIMIT 1",
                [activityData.activity_id]
            );

            if (activities.length === 0) {
                throw createHttpError(404, "Activity not found");
            }
        }

        const [insertResult] = await connection.query(
            `
                INSERT INTO student_activities
                    (student_id, activity_id, custom_activity_name, activity_date, points_awarded, status, remarks, verified_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, NOW())
            `,
            [
                studentId,
                activityData.activity_id,
                activityData.custom_activity_name,
                activityData.activity_date,
                activityData.points_awarded,
                APPROVED_STATUS,
                activityData.remarks
            ]
        );

        const totalPoints = await recalculateStudentTotalPoints(connection, studentId);

        return {
            student_activity_id: insertResult.insertId,
            total_points: totalPoints
        };
    });
};

const addStudentActivityHandler = asyncHandler(async (req, res) => {
    const studentId = parsePositiveId(req.params.studentId);

    if (!studentId) {
        return res.status(400).json({ message: "Valid student ID is required" });
    }

    const activityData = validateStudentActivity(req.body);

    if (activityData.error) {
        return res.status(400).json({ message: activityData.error });
    }

    const result = await addStudentActivity(studentId, activityData);

    return res.status(201).json({
        message: "Activity added successfully",
        student_activity_id: result.student_activity_id,
        total_points: result.total_points
    });
});

const addLegacyActivityHandler = asyncHandler(async (req, res) => {
    const studentId = parsePositiveId(req.body?.student_id);

    if (!studentId) {
        return res.status(400).json({ message: "student_id is required" });
    }

    const activityData = validateStudentActivity(req.body);

    if (activityData.error) {
        return res.status(400).json({ message: activityData.error });
    }

    const result = await addStudentActivity(studentId, activityData);

    return res.status(201).json({
        message: "Activity added successfully",
        student_activity_id: result.student_activity_id,
        total_points: result.total_points
    });
});

const getStudentActivitiesHandler = asyncHandler(async (req, res) => {
    const studentId = parsePositiveId(req.params.studentId);

    if (!studentId) {
        return res.status(400).json({ message: "Valid student ID is required" });
    }

    const student = await getStudentById(studentId);

    if (!student) {
        return res.status(404).json({ message: "Student not found" });
    }

    const activities = await getStudentActivities(studentId);
    return res.json(activities);
});

const updateStudentActivityHandler = asyncHandler(async (req, res) => {
    const studentActivityId = parsePositiveId(req.params.id);
    const studentId = parsePositiveId(req.body?.student_id);

    if (!studentActivityId) {
        return res.status(400).json({ message: "Valid activity ID is required" });
    }

    if (!studentId) {
        return res.status(400).json({ message: "student_id is required" });
    }

    const activityData = validateStudentActivity(req.body);

    if (activityData.error) {
        return res.status(400).json({ message: activityData.error });
    }

    const result = await withTransaction(async (connection) => {
        if (activityData.activity_id) {
            const [activities] = await connection.query(
                "SELECT activity_id FROM activities WHERE activity_id = ? LIMIT 1",
                [activityData.activity_id]
            );

            if (activities.length === 0) {
                throw createHttpError(404, "Activity not found");
            }
        }

        const [updateResult] = await connection.query(
            `
                UPDATE student_activities
                SET activity_id = ?,
                    custom_activity_name = ?,
                    activity_date = ?,
                    points_awarded = ?,
                    remarks = ?,
                    status = ?,
                    verified_at = NOW()
                WHERE student_activity_id = ? AND student_id = ?
            `,
            [
                activityData.activity_id,
                activityData.custom_activity_name,
                activityData.activity_date,
                activityData.points_awarded,
                activityData.remarks,
                APPROVED_STATUS,
                studentActivityId,
                studentId
            ]
        );

        if (updateResult.affectedRows === 0) {
            throw createHttpError(404, "Activity not found");
        }

        const totalPoints = await recalculateStudentTotalPoints(connection, studentId);
        return { total_points: totalPoints };
    });

    return res.json({
        message: "Activity updated successfully",
        total_points: result.total_points
    });
});

const deleteStudentActivityHandler = asyncHandler(async (req, res) => {
    const studentActivityId = parsePositiveId(req.params.id);
    const studentId = parsePositiveId(req.body?.student_id || req.query.student_id);

    if (!studentActivityId) {
        return res.status(400).json({ message: "Valid activity ID is required" });
    }

    if (!studentId) {
        return res.status(400).json({ message: "student_id is required" });
    }

    const result = await withTransaction(async (connection) => {
        const [deleteResult] = await connection.query(
            "DELETE FROM student_activities WHERE student_activity_id = ? AND student_id = ?",
            [studentActivityId, studentId]
        );

        if (deleteResult.affectedRows === 0) {
            throw createHttpError(404, "Activity not found");
        }

        const totalPoints = await recalculateStudentTotalPoints(connection, studentId);
        return { total_points: totalPoints };
    });

    return res.json({
        message: "Activity deleted successfully",
        total_points: result.total_points
    });
});

const getTeacherStudentsHandler = asyncHandler(async (req, res) => {
    const filters = {
        branch: trimString(req.query.branch),
        semester: trimString(req.query.semester),
        section: trimString(req.query.section)
    };

    const students = await getStudents(filters);
    return res.json(students);
});

const searchStudentsHandler = asyncHandler(async (req, res) => {
    const searchQuery = trimString(req.query.query);

    if (!searchQuery) {
        return res.status(400).json({ message: "Search query is required" });
    }

    const searchTerm = `%${searchQuery.toLowerCase()}%`;
    const students = await query(
        `
            SELECT
                s.student_id,
                s.full_name,
                s.usn,
                b.branch_code,
                b.branch_name,
                b.branch_code AS branch,
                s.semester,
                s.section,
                s.total_points
            FROM students s
            INNER JOIN branches b ON b.branch_id = s.branch_id
            WHERE LOWER(s.usn) LIKE ? OR LOWER(s.full_name) LIKE ?
            ORDER BY b.branch_code ASC, s.semester ASC, s.section ASC, s.full_name ASC
        `,
        [searchTerm, searchTerm]
    );

    return res.json(students);
});

const getBranchesHandler = asyncHandler(async (req, res) => {
    const branches = await query(
        `
            SELECT branch_id, branch_code, branch_name, created_at
            FROM branches
            ORDER BY branch_code ASC
        `
    );

    return res.json(branches);
});

const getActivityCategoriesHandler = asyncHandler(async (req, res) => {
    const categories = await query(
        `
            SELECT category_id, category_name, description, max_points, created_at
            FROM activity_categories
            ORDER BY category_name ASC
        `
    );

    return res.json(categories);
});

const getMasterActivitiesHandler = asyncHandler(async (req, res) => {
    const activities = await query(
        `
            SELECT
                a.activity_id,
                a.category_id,
                c.category_name,
                a.activity_name,
                a.description,
                a.default_points,
                a.created_at
            FROM activities a
            LEFT JOIN activity_categories c ON c.category_id = a.category_id
            ORDER BY c.category_name ASC, a.activity_name ASC
        `
    );

    return res.json(activities);
});

app.get("/", (req, res) => {
    res.send("AICTE.T.S Backend Running");
});

app.post("/register", registerStudent);
app.post("/student/register", registerStudent);
app.post("/teacher/register", registerTeacher);

app.post("/login", loginHandler);
app.post("/teacher/login", teacherLoginHandler);

app.get("/student/dashboard", verifyToken, requireStudent, getAuthenticatedStudentDashboardHandler);
app.get("/student/:studentId/dashboard", getStudentDashboardHandler);
app.get("/student/:id", getStudentProfileHandler);

app.post("/student/:studentId/activities", addStudentActivityHandler);
app.post("/activities", addLegacyActivityHandler);
app.get("/activities", getMasterActivitiesHandler);
app.get("/activities/:studentId", getStudentActivitiesHandler);
app.put("/activities/:id", updateStudentActivityHandler);
app.delete("/activities/:id", deleteStudentActivityHandler);

app.get("/teacher/students", getTeacherStudentsHandler);
app.get("/teacher/student/:studentId/details", getStudentDashboardHandler);
app.get("/students", getTeacherStudentsHandler);
app.get("/students/search", searchStudentsHandler);
app.get("/students/filter", getTeacherStudentsHandler);

app.get("/branches", getBranchesHandler);
app.get("/activity-categories", getActivityCategoriesHandler);

app.use((error, req, res, next) => {
    const duplicateMessage = getDuplicateRegistrationMessage(error);

    if (duplicateMessage) {
        return res.status(409).json({ message: duplicateMessage });
    }

    if (error.statusCode) {
        return res.status(error.statusCode).json({ message: error.message });
    }

    console.error("Server error:", error.message);
    return res.status(500).json({ message: "Server error" });
});

const PORT = process.env.PORT || 5000;

app.listen(PORT, () => {
    console.log(`Server running on port ${PORT}`);
});
