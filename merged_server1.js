// ***********************************************
// ** 网络安全攻防竞赛系统 - 主服务器入口文件 **
// ** 技术栈: Node.js + Express + WebSocket + Sequelize + MySQL **
// ** 功能: 用户认证、题目管理、提交评分、实时排行榜、限时考试、SQL注入靶场 **
// ***********************************************

// 导入核心模块
const express = require('express');
const fs = require('fs');
const path = require('path');
const cors = require('cors');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const multer = require('multer');
const WebSocket = require('ws');
const http = require('http');
const cookieParser = require('cookie-parser');

// ***********************************************
// ** 1. 结构化日志工具 **
// ** 功能: 提供统一的日志记录接口，支持不同日志级别和结构化输出 **
// ***********************************************
const logger = {
    // 日志级别
    levels: ['debug', 'info', 'warn', 'error'],
    currentLevel: 'info',
    
    // 格式化时间戳
    getTimestamp() {
        return new Date().toISOString();
    },
    
    // 基础日志方法
    log(level, message, context = {}) {
        // 检查日志级别
        const levelIndex = this.levels.indexOf(level);
        const currentLevelIndex = this.levels.indexOf(this.currentLevel);
        
        if (levelIndex < currentLevelIndex) {
            return; // 跳过低于当前级别的日志
        }
        
        // 构建日志对象
        const logEntry = {
            timestamp: this.getTimestamp(),
            level,
            message,
            ...context
        };
        
        // 输出到控制台（带颜色）
        const colors = {
            debug: '\x1b[36m', // 青色
            info: '\x1b[32m',  // 绿色
            warn: '\x1b[33m',  // 黄色
            error: '\x1b[31m'  // 红色
        };
        
        const resetColor = '\x1b[0m';
        console.log(`${colors[level]}[${level.toUpperCase()}]${resetColor} ${this.getTimestamp()} - ${message}`, context);
        
        // 可选：写入日志文件
        // fs.appendFileSync('server.log', JSON.stringify(logEntry) + '\n');
    },
    
    // 便捷方法
    debug(message, context) {
        this.log('debug', message, context);
    },
    
    info(message, context) {
        this.log('info', message, context);
    },
    
    warn(message, context) {
        this.log('warn', message, context);
    },
    
    error(message, context) {
        this.log('error', message, context);
    }
};
// ***********************************************
// ** 2. 应用初始化和配置 **
// ** 功能: 初始化Express应用，配置端口、密钥和中间件 **
// ***********************************************

// 创建Express应用实例
const app = express();

// 配置端口
const PORT = process.env.PORT || 3003;

// JWT密钥配置
const JWT_SECRET = process.env.JWT_SECRET || 'acm_competition_secret_key_secure_2025_12_15'; // 开发环境默认值（长度≥32字符）

// 定义数据文件路径
const ANNOUNCEMENTS_FILE = path.join(__dirname, 'data', 'announcements.json');

// ***********************************************
// ** 3. 中间件配置 **
// ** 功能: 配置CORS、JSON解析和静态文件服务 **
// ***********************************************

// 配置CORS，允许跨域请求
app.use(cors());

// 解析cookie
app.use(cookieParser());

// 解析JSON请求体
app.use(express.json());

// 拦截problem_solve.html请求，禁止新注册用户访问
app.use(async (req, res, next) => {
    // 检查是否请求的是problem_solve.html
    if (req.path === '/problem_solve.html') {
        // 尝试从cookie获取token
        const token = req.cookies.token || req.headers.authorization?.split(' ')[1];
        
        if (token) {
            try {
                // 验证JWT令牌
                const decoded = jwt.verify(token, JWT_SECRET);
                // 查找用户
                const users = await getUsers();
                const user = users.find(u => u.id === decoded.id || u.id === decoded.userId);
                
                if (user && user.registered_at) {
                    // 计算注册时间与当前时间的差值（小时）
                    const now = new Date();
                    const registeredAt = new Date(user.registered_at);
                    const hoursSinceRegistration = (now - registeredAt) / (1000 * 60 * 60);
                    
                    // 如果是新注册用户（24小时内），重定向到problem_solve_timed.html
                    if (hoursSinceRegistration < 24) {
                        console.log(`新注册用户 ${user.username} 尝试访问problem_solve.html，已重定向到限时考试页面`);
                        return res.redirect('/problem_solve_timed.html');
                    }
                }
            } catch (error) {
                // 令牌无效或其他错误，继续处理
            }
        }
    }
    
    next();
});

// 服务public目录和根目录下的静态文件
app.use(express.static('public'));
app.use(express.static('.'));

// 移除服务器指纹，提高安全性
app.disable('x-powered-by');

// ***********************************************
// ** 4. 文件上传配置 **
// ** 功能: 配置multer，支持PHP文件上传，用于SQL注入靶场 **
// ***********************************************

// 确保上传目录存在
const uploadDir = path.join(__dirname, 'uploads');
if (!fs.existsSync(uploadDir)) {
    fs.mkdirSync(uploadDir);
}

// 配置multer用于文件上传
const storage = multer.diskStorage({
    destination: function (req, file, cb) {
        cb(null, 'uploads/');
    },
    filename: function (req, file, cb) {
        // 保存原始文件名，但添加时间戳前缀以避免冲突
        const timestamp = Date.now();
        // 为PHP文件添加特殊前缀，防止直接执行
        const filename = file.originalname.endsWith('.php') ? `php_${timestamp}_${file.originalname}` : `${timestamp}_${file.originalname}`;
        cb(null, filename);
    }
});

// 文件过滤器，只允许PHP文件
const fileFilter = (req, file, cb) => {
    if (file.mimetype === 'application/x-httpd-php' || file.originalname.endsWith('.php')) {
        cb(null, true);
    } else {
        cb(new Error('只允许上传PHP文件'), false);
    }
};

const upload = multer({ 
    storage: storage, 
    fileFilter: fileFilter,
    limits: {
        fileSize: 5 * 1024 * 1024 // 限制文件大小为5MB
    }
});

// 禁止直接访问uploads目录，提高安全性
// app.use('/uploads', express.static('uploads'));

// 数据存储文件路径
const USERS_FILE = path.join(__dirname, 'data', 'users.json');
const PROBLEMS_FILE = path.join(__dirname, 'data', 'problems.json');
const SUBMISSIONS_FILE = path.join(__dirname, 'data', 'submissions.json');
const CONTESTS_FILE = path.join(__dirname, 'data', 'contests.json');

// 日志文件路径
const LOGS_DIR = path.join(__dirname, 'logs');
const OPERATION_LOG_FILE = path.join(LOGS_DIR, 'operation.log');
const ANOMALY_LOG_FILE = path.join(LOGS_DIR, 'anomaly.log');

// 确保目录存在
const dataDir = path.join(__dirname, 'data');
if (!fs.existsSync(dataDir)) {
    fs.mkdirSync(dataDir);
}

// 创建日志目录
if (!fs.existsSync(LOGS_DIR)) {
    fs.mkdirSync(LOGS_DIR);
}

// 日志记录函数
function logOperation(ip, targetId, action, details) {
    const logEntry = `${new Date().toISOString()} - IP: ${ip} - 靶场: ${targetId} - 操作: ${action} - 详情: ${details}\n`;
    fs.appendFileSync(OPERATION_LOG_FILE, logEntry);
    logger.info('靶场操作记录', {
        ip,
        targetId,
        action,
        details
    });
}

// 异常日志记录函数
function logAnomaly(ip, targetId, action, details) {
    const logEntry = `${new Date().toISOString()} - IP: ${ip} - 靶场: ${targetId} - 异常: ${action} - 详情: ${details}\n`;
    fs.appendFileSync(ANOMALY_LOG_FILE, logEntry);
    logger.warn('靶场异常记录', {
        ip,
        targetId,
        action,
        details
    });
}

// 跨靶场访问检测函数
function detectCrossTargetAccess(query, currentTargetId) {
    // 替换URL编码的空格和加号为普通空格
    const decodedQuery = query.replace(/%20/g, ' ').replace(/\+/g, ' ').toLowerCase();
    
    // 提取SQL语句中的表名，支持多种格式
    const tableRegex = /\bfrom\s+([a-zA-Z0-9_]+)|\bjoin\s+([a-zA-Z0-9_]+)/gi;
    const tables = [];
    let match;
    
    while ((match = tableRegex.exec(decodedQuery)) !== null) {
        const tableName = match[1] || match[2];
        if (tableName) {
            tables.push(tableName);
        }
    }
    
    // 检测是否访问了其他靶场的表
    const crossTargetTables = [];
    for (const table of tables) {
        // 检查表名是否包含其他靶场的ID，支持flag_5格式
        const tableTargetMatch = table.match(/^(users|flag|key|data|info|secret)_([0-9]+)/);
        if (tableTargetMatch) {
            const tableTargetId = parseInt(tableTargetMatch[2]);
            if (tableTargetId !== currentTargetId) {
                crossTargetTables.push(table);
            }
        }
    }
    
    return crossTargetTables;
}

// 操作记录存储，用于实时监控
const operationHistory = [];
const MAX_HISTORY_SIZE = 1000; // 最多保存1000条记录
const activeIPs = new Set(); // 保存当前活跃的IP地址
const firstClickTracker = new Map(); // 跟踪每个靶场是否被首次点击，格式: { targetId: boolean }

// 添加操作记录
function addOperationRecord(ip, targetId, action, details, isAnomaly = false, username = 'unknown') {
    // 定义靶场名称映射
    const targetNames = {
        1: '靶场1：简单字符串注入',
        2: '靶场2：数字型注入',
        3: '靶场3：报错注入',
        4: '靶场4：布尔盲注',
        5: '靶场5：时间盲注'
    };
    
    // 转换为具体的靶场名称
    const targetName = targetNames[targetId] || `靶场${targetId}`;
    
    const record = {
        timestamp: new Date().toISOString(),
        ip,
        targetId,
        targetName,
        username,
        action,
        details,
        isAnomaly
    };
    
    // 添加到历史记录
    operationHistory.unshift(record);
    console.log('📝 操作记录已添加:', record);
    console.log('📊 当前操作记录数:', operationHistory.length);
    console.log('📋 当前活跃IP数:', activeIPs.size);
    
    // 限制历史记录大小
    if (operationHistory.length > MAX_HISTORY_SIZE) {
        operationHistory.pop();
    }
    
    // 记录到日志文件，使用用户要求的格式，显示具体的靶场名称
    const logDetails = `用户：${username} 靶场：${targetName} 提交语句：${details}`;
    if (isAnomaly) {
        logAnomaly(ip, targetId, action, logDetails);
    } else {
        logOperation(ip, targetId, action, logDetails);
    }
    
    // 添加IP到活跃IP集合
    activeIPs.add(ip);
    
    // 设置IP超时机制（10分钟无活动则移除）
    setTimeout(() => {
        // 检查该IP是否有新的活动记录
        const hasRecentActivity = operationHistory.some(log => log.ip === ip && new Date(log.timestamp) > new Date(Date.now() - 10 * 60 * 1000));
        if (!hasRecentActivity) {
            activeIPs.delete(ip);
        }
    }, 10 * 60 * 1000);
}

// 初始化数据文件
if (!fs.existsSync(USERS_FILE)) {
    fs.writeFileSync(USERS_FILE, JSON.stringify([]));
}
if (!fs.existsSync(PROBLEMS_FILE)) {
    fs.writeFileSync(PROBLEMS_FILE, JSON.stringify([]));
}
if (!fs.existsSync(SUBMISSIONS_FILE)) {
    fs.writeFileSync(SUBMISSIONS_FILE, JSON.stringify([]));
}


if (!fs.existsSync(CONTESTS_FILE)) {
    // 初始化考试时间配置
    const startTime = new Date('2025-12-18T20:00:00+08:00'); // 12月18日20:00开始
    const endTime = new Date('2025-12-18T21:30:00+08:00'); // 12月18日21:30结束
    
    const contestConfig = {
        "id": "contest-001",
        "title": "SQL注入实战考试",
        "startTime": startTime.toISOString(), // 考试开始时间
        "endTime": endTime.toISOString(),   // 考试结束时间
        "duration": 90, // 考试时长（分钟）
        "status": "upcoming" // upcoming, ongoing, ended
    };
    fs.writeFileSync(CONTESTS_FILE, JSON.stringify([contestConfig]));
} else {
    // 如果文件已存在，直接修改现有考试配置
        const contests = JSON.parse(fs.readFileSync(CONTESTS_FILE, 'utf8'));
        const now = new Date();
        const startTime = new Date('2025-12-18T20:00:00+08:00'); // 12月18日20:00开始
        const endTime = new Date('2025-12-18T21:30:00+08:00'); // 12月18日21:30结束
        
        // 修改所有考试配置
        for (const contest of contests) {
            contest.startTime = startTime.toISOString();
            contest.endTime = endTime.toISOString();
            contest.duration = 90;
            // 重新计算考试状态
            if (now < startTime) {
                contest.status = 'upcoming';
            } else if (now >= startTime && now <= endTime) {
                contest.status = 'ongoing';
                contest.canAccess = true;
            } else {
                contest.status = 'ended';
            }
        }
    
    fs.writeFileSync(CONTESTS_FILE, JSON.stringify(contests, null, 2));
}

// 导入数据库模型
const User = require('./models/User');
const Problem = require('./models/Problem');
const Submission = require('./models/Submission');
const Contest = require('./models/Contest');

// 将problems.json中的数据导入到数据库
async function importProblemsFromJson() {
    try {
        // 读取JSON文件
        const problemsJson = JSON.parse(fs.readFileSync(PROBLEMS_FILE, 'utf8'));
        
        // 先删除所有现有的题目数据，确保与JSON文件完全一致
        await Problem.destroy({
            where: {},
            truncate: true
        });
        console.log('🗑️  已删除所有现有的题目数据');
        
        // 批量导入到数据库
        for (const problem of problemsJson) {
            await Problem.upsert({
                id: problem.id,
                title: problem.title,
                description: problem.description,
                difficulty: problem.difficulty,
                category: problem.category,
                score: problem.score,
                answer: problem.answer,
                input: problem.input,
                output: problem.output,
                sample: problem.sample,
                tags: problem.tags,
                created_at: new Date(problem.createdAt || Date.now())
            });
        }
        
        console.log('✅ 题目数据已从JSON文件导入到数据库');
    } catch (error) {
        console.error('导入题目数据失败:', error);
    }
}

// 调用导入函数
importProblemsFromJson();

// 读取用户数据
async function getUsers() {
    try {
        return await User.findAll();
    } catch (error) {
        console.error('获取用户数据失败:', error);
        return [];
    }
}

// 保存用户数据
async function saveUsers(users) {
    try {
        // 使用bulkCreate或update方法保存用户数据
        for (const user of users) {
            await User.upsert(user);
        }
    } catch (error) {
        console.error('保存用户数据失败:', error);
    }
}

// 读取题目数据
async function getProblems() {
    try {
        return await Problem.findAll();
    } catch (error) {
        console.error('获取题目数据失败:', error);
        return [];
    }
}

// 保存题目数据
async function saveProblems(problems) {
    try {
        // 使用bulkCreate或update方法保存题目数据
        for (const problem of problems) {
            await Problem.upsert(problem);
        }
    } catch (error) {
        console.error('保存题目数据失败:', error);
    }
}

// 读取提交记录
async function getSubmissions() {
    try {
        return await Submission.findAll();
    } catch (error) {
        console.error('获取提交记录失败:', error);
        return [];
    }
}

// 保存提交记录
async function saveSubmissions(submissions) {
    try {
        // 使用bulkCreate方法保存提交记录
        await Submission.bulkCreate(submissions, {
            updateOnDuplicate: ['answer', 'is_correct', 'updated_at']
        });
    } catch (error) {
        console.error('保存提交记录失败:', error);
    }
}

// 读取考试配置
async function getContests() {
    try {
        return await Contest.findAll();
    } catch (error) {
        console.error('获取考试配置失败:', error);
        return [];
    }
}

// 保存考试配置
async function saveContests(contests) {
    try {
        // 使用bulkCreate或update方法保存考试配置
        for (const contest of contests) {
            await Contest.upsert(contest);
        }
    } catch (error) {
        console.error('保存考试配置失败:', error);
    }
}

// ***********************************************
// ** 公告功能核心逻辑 **
// ** 功能: 管理系统公告，包括读取、添加、删除、更新公告 **
// ***********************************************

// 读取所有公告
async function getAnnouncements() {
    try {
        // 检查文件是否存在
        if (!fs.existsSync(ANNOUNCEMENTS_FILE)) {
            // 如果文件不存在，创建空文件
            fs.writeFileSync(ANNOUNCEMENTS_FILE, JSON.stringify([]));
            return [];
        }
        
        const data = fs.readFileSync(ANNOUNCEMENTS_FILE, 'utf8');
        return JSON.parse(data);
    } catch (error) {
        console.error('读取公告失败:', error);
        return [];
    }
}

// 添加新公告
async function addAnnouncement(title, content, author = 'admin') {
    try {
        const announcements = await getAnnouncements();
        
        const newAnnouncement = {
            id: Date.now().toString(),
            title,
            content,
            author,
            createdAt: new Date().toISOString(),
            updatedAt: new Date().toISOString()
        };
        
        announcements.push(newAnnouncement);
        fs.writeFileSync(ANNOUNCEMENTS_FILE, JSON.stringify(announcements, null, 2));
        
        return newAnnouncement;
    } catch (error) {
        console.error('添加公告失败:', error);
        throw new Error('添加公告失败');
    }
}

// 删除公告
async function deleteAnnouncement(announcementId) {
    try {
        const announcements = await getAnnouncements();
        const updatedAnnouncements = announcements.filter(ann => ann.id !== announcementId);
        
        fs.writeFileSync(ANNOUNCEMENTS_FILE, JSON.stringify(updatedAnnouncements, null, 2));
        return true;
    } catch (error) {
        console.error('删除公告失败:', error);
        throw new Error('删除公告失败');
    }
}

// 更新公告
async function updateAnnouncement(announcementId, title, content) {
    try {
        const announcements = await getAnnouncements();
        const index = announcements.findIndex(ann => ann.id === announcementId);
        
        if (index === -1) {
            throw new Error('公告不存在');
        }
        
        announcements[index] = {
            ...announcements[index],
            title,
            content,
            updatedAt: new Date().toISOString()
        };
        
        fs.writeFileSync(ANNOUNCEMENTS_FILE, JSON.stringify(announcements, null, 2));
        return announcements[index];
    } catch (error) {
        console.error('更新公告失败:', error);
        throw new Error('更新公告失败');
    }
}

// 获取当前考试状态
async function getCurrentContest() {
    try {
        const contests = await getContests();
        if (contests.length === 0) return null;
        
        const contest = contests[0];
        const now = new Date();
        // 兼容两种命名方式：数据库使用下划线命名，JSON配置文件使用驼峰命名
        const startTime = new Date(contest.start_time || contest.startTime);
        const endTime = new Date(contest.end_time || contest.endTime);
        
        // 更新考试状态
        if (now < startTime) {
            contest.status = 'upcoming';
        } else if (now >= startTime && now <= endTime) {
            contest.status = 'ongoing';
        } else {
            contest.status = 'ended';
        }
        
        // 计算剩余时间
        let timeRemaining = 0;
        if (contest.status === 'upcoming') {
            timeRemaining = Math.ceil((startTime - now) / 1000); // 秒
        } else if (contest.status === 'ongoing') {
            timeRemaining = Math.ceil((endTime - now) / 1000); // 秒
        }
        
        // 将Sequelize模型转换为普通对象
        const contestObj = contest.toJSON ? contest.toJSON() : contest;
        
        return {
            ...contestObj,
            startTime: startTime.toISOString(),
            endTime: endTime.toISOString(),
            timeRemaining
        };
    } catch (error) {
        console.error('获取当前考试状态失败:', error);
        return null;
    }
}

// JWT验证中间件 - 必须登录
function authenticateToken(req, res, next) {
    // 从Authorization头获取令牌
    const authHeader = req.headers['authorization'];
    let token = authHeader && authHeader.split(' ')[1];
    
    // 如果Authorization头中没有令牌，尝试从cookie中获取
    if (!token) {
        token = req.cookies && req.cookies.token;
    }
    
    // 如果cookie中也没有令牌，尝试从session中获取
    if (!token && req.session) {
        token = req.session.token;
    }
    
    if (token == null) {
        logger.warn('缺少认证令牌', { 
            url: req.originalUrl, 
            method: req.method, 
            ip: req.ip 
        });
        return res.status(401).json({ error: '未提供认证令牌' });
    }
    
    jwt.verify(token, JWT_SECRET, async (err, decoded) => {
        if (err) {
            logger.warn('无效的JWT令牌', { 
                url: req.originalUrl, 
                method: req.method, 
                ip: req.ip,
                error: err.message 
            });
            return res.status(403).json({ error: '认证令牌无效或已过期' });
        }
        
        // 不再检查用户是否存在，只验证JWT令牌的有效性
        // 这样可以解决服务器重启后用户数据重置导致的403错误
        req.user = decoded;
        next();
    });
}

// 可选JWT验证中间件 - 尝试获取用户信息，但允许未登录用户访问
function optionalAuthenticateToken(req, res, next) {
    // 从Authorization头获取令牌
    const authHeader = req.headers['authorization'];
    let token = authHeader && authHeader.split(' ')[1];
    
    // 如果Authorization头中没有令牌，尝试从cookie中获取
    if (!token) {
        token = req.cookies && req.cookies.token;
    }
    
    // 如果cookie中也没有令牌，尝试从session中获取
    if (!token && req.session) {
        token = req.session.token;
    }
    
    if (token == null) {
        // 没有令牌，允许请求继续
        next();
        return;
    }
    
    jwt.verify(token, JWT_SECRET, async (err, decoded) => {
        if (err) {
            // 令牌无效，允许请求继续
            next();
            return;
        }
        
        // 额外检查用户是否存在
        try {
            const users = await getUsers();
            const user = users.find(u => u.id === decoded.id);
            
            if (user) {
                req.user = decoded;
            }
            // 无论用户是否存在，都允许请求继续
            next();
        } catch (error) {
            logger.error('可选JWT验证过程中出错', { 
                url: req.originalUrl, 
                method: req.method, 
                error: error.message 
            });
            // 发生错误，允许请求继续
            next();
        }
    });
}

// 教师权限验证中间件
async function requireTeacher(req, res, next) {
    try {
        // 从JWT令牌中获取用户角色，不再检查数据库中的用户
        // 这样可以解决服务器重启后用户数据重置导致的错误
        const userRole = req.user.role || 'student';
        
        // 验证角色
        const validRoles = ['admin', 'teacher'];
        if (!validRoles.includes(userRole)) {
            logger.warn('权限不足', { 
                userId: req.user.id,
                userRole: userRole,
                requiredRoles: validRoles,
                url: req.originalUrl, 
                method: req.method 
            });
            return res.status(403).json({ 
                error: `需要以下角色之一: ${validRoles.join(', ')}`,
                currentRole: userRole
            });
        }
        
        next();
    } catch (error) {
        logger.error('教师权限验证错误', { 
            url: req.originalUrl, 
            method: req.method, 
            error: error.message 
        });
        res.status(500).json({ error: '服务器内部错误' });
    }
}

// 管理员权限验证中间件
async function requireAdmin(req, res, next) {
    try {
        // 直接从数据库获取用户信息，确保用户存在
        const user = await User.findOne({ where: { username: req.user.username } });
        
        // 如果用户不存在，拒绝访问
        if (!user) {
            logger.warn('用户不存在', { 
                userId: req.user.id,
                username: req.user.username,
                url: req.originalUrl, 
                method: req.method 
            });
            return res.status(403).json({ error: '用户不存在' });
        }
        
        // 确保用户是管理员
        if (user.role !== 'admin') {
            logger.warn('需要管理员权限', { 
                userId: user.id,
                username: user.username,
                userRole: user.role,
                url: req.originalUrl, 
                method: req.method 
            });
            return res.status(403).json({ 
                error: '需要管理员权限',
                currentRole: user.role,
                availableAdmins: ['admin', 'admin2'],
                availableAdminPassword: 'admin123'
            });
        }
        
        // 验证通过，允许访问
        next();
    } catch (error) {
        logger.error('管理员权限验证错误', { 
            url: req.originalUrl, 
            method: req.method, 
            error: error.message 
        });
        res.status(500).json({ error: '服务器内部错误' });
    }
}

// 导入MySQL库
const mysql = require('mysql2/promise');

// MySQL连接配置
const mysqlConfig = {
    host: process.env.MYSQL_HOST || 'localhost',
    user: process.env.MYSQL_USER || 'root',
    password: process.env.MYSQL_PASSWORD || 'root',
    database: process.env.MYSQL_DATABASE || 'sql_injection_targets',
    connectTimeout: 5000
};

// 初始化数据库
async function initializeDatabase() {
    try {
        // 使用用户指定的root账户和密码
        console.log('正在连接到MySQL服务器...');
        console.log(`MySQL配置: host=${mysqlConfig.host}, user=${mysqlConfig.user}`); // 不记录密码，保护敏感信息
        
        // 创建连接池，不指定数据库
        const initPool = mysql.createPool({
            host: mysqlConfig.host,
            user: mysqlConfig.user,
            password: mysqlConfig.password,
            connectTimeout: 5000
        });
        
        // 创建数据库（如果不存在）
        await initPool.execute(`CREATE DATABASE IF NOT EXISTS ${mysqlConfig.database}`);
        console.log('数据库初始化成功');
        
        // 关闭初始化连接池
        await initPool.end();
        
        // 检查MySQL权限
        const hasPermissions = await checkMysqlPermissions();
        if (!hasPermissions) {
            console.error('⚠️ MySQL权限不足，可能会影响靶场功能');
        }
        
        // 创建表和测试数据
        await createTablesAndTestData();
        
        // 从JSON文件导入题目数据到数据库
        await importProblemsFromJson();
        
        // 创建初始admin用户（如果不存在）
        try {
            const adminUsers = await User.findAll({ where: { username: 'admin' } });
            if (adminUsers.length === 0) {
                const hashedPassword = await bcrypt.hash('admin123', 10);
                await User.create({
                    id: Date.now().toString(),
                    username: 'admin',
                    password: hashedPassword,
                    role: 'admin',
                    solved_problems: [],
                    score: 0,
                    registered_at: new Date()
                });
                console.log('✅ 初始admin用户创建成功');
            }
        } catch (error) {
            console.error('创建初始admin用户失败:', error);
        }
    } catch (err) {
        console.error('数据库初始化错误:', err.message);
        console.error('错误详情:', err.stack);
    }
}

// 创建表和测试数据
async function createTablesAndTestData() {
    let pool = null;
    
    try {
        // 创建连接池
        pool = mysql.createPool({
            ...mysqlConfig,
            connectionLimit: 5,
            waitForConnections: true,
            queueLimit: 0
        });
        
        // 先删除所有旧表，确保表结构正确
        console.log('正在删除旧表...');
        
        // 删除主表，包括名为'flag'的真实表
        for (let i = 1; i <= 6; i++) {
            await pool.execute(`DROP TABLE IF EXISTS users_${i}`);
            await pool.execute(`DROP TABLE IF EXISTS flag_${i}`);
        }
        
        // 删除名为'flag'的真实表（如果存在）
        await pool.execute(`DROP TABLE IF EXISTS flag`);
        
        // 删除所有可能存在的假表，使用更通用的匹配模式
        try {
            const [allTables] = await pool.execute(`SHOW TABLES`);
            if (Array.isArray(allTables)) {
                for (const tableRow of allTables) {
                    const tableName = tableRow[Object.keys(tableRow)[0]];
                    // 删除所有包含下划线的表，确保彻底清理
                    if (tableName.includes('_')) {
                        await pool.execute(`DROP TABLE IF EXISTS ${tableName}`);
                    }
                }
            }
        } catch (err) {
            console.error('删除假表错误:', err.message);
        }
        
        console.log('旧表删除完成');
        
        // 生成随机字段名的函数
        function generateRandomFieldName() {
            const prefixes = ['secret', 'confidential', 'sensitive', 'hidden', 'private', 'top_secret', 'classified', 'protected'];
            const suffixes = ['data', 'value', 'info', 'flag', 'key', 'token', 'code', 'string'];
            const prefix = prefixes[Math.floor(Math.random() * prefixes.length)];
            const suffix = suffixes[Math.floor(Math.random() * suffixes.length)];
            return `${prefix}_${suffix}`;
        }
        
        // 生成假表名的函数
        function generateFakeTableName(targetId) {
            const prefixes = ['flag', 'secret', 'data', 'info', 'key'];
            const suffixes = ['backup', 'test', 'dev', 'temp', 'staging', 'copy', 'sample', 'demo'];
            const prefix = prefixes[Math.floor(Math.random() * prefixes.length)];
            const suffix = suffixes[Math.floor(Math.random() * suffixes.length)];
            // 生成类似真实表名但实际是假的表名
            return `${prefix}_${targetId}_${suffix}`;
        }
        
        // 生成真实flag表名的函数，根据用户要求，返回"flag_每道题对应的每一个靶场"形式
        function generateRealTableName(targetId) {
            // 用户要求真表的名称为flag_靶场ID，如flag_1, flag_2, ..., flag_5
            return `flag_${targetId}`;
        }
        
        // 存储每个靶场的flag字段名和表名
        const flagConfig = {};
        
        // 重新创建所有靶场的表和数据
        for (let i = 1; i <= 5; i++) {
            console.log(`正在创建靶场${i}的表...`);
            
            // 生成随机的flag字段名
            const flagFieldName = generateRandomFieldName();
            // 生成随机的真实flag表名
            const flagTableName = generateRealTableName(i);
            
            // 存储配置
            flagConfig[i] = {
                tableName: flagTableName,
                fieldName: flagFieldName
            };
            
            console.log(`靶场${i}的真实表名为：${flagTableName}，字段名为：${flagFieldName}`);
            
            // 创建users_i表
            await pool.execute(`
                CREATE TABLE users_${i} (
                    id INT PRIMARY KEY AUTO_INCREMENT,
                    username VARCHAR(50) NOT NULL,
                    password VARCHAR(50) NOT NULL
                )
            `);
            
            // 插入测试数据到users_i表
            await pool.execute(`
                INSERT INTO users_${i} (username, password) VALUES
                ('admin', 'admin123'),
                ('user1', 'user123'),
                ('user2', 'user456')
            `);
            
            // 为每个靶场创建自己的真实表，不共享
            await pool.execute(`
                CREATE TABLE ${flagTableName} (
                    id INT PRIMARY KEY AUTO_INCREMENT,
                    ${flagFieldName} VARCHAR(100) NOT NULL
                )
            `);
            
            // 插入初始flag数据
            await pool.execute(`
                INSERT INTO ${flagTableName} (${flagFieldName}) VALUES
                ('FLAG{DYNAMIC_FLAG_PLACEHOLDER_${i}}')
            `);
            
            console.log(`靶场${i}的真实表已创建：${flagTableName}`);
            
            // 创建1个假的flag表，根据用户要求减少混淆
            for (let j = 0; j < 1; j++) {
                const fakeTableName = generateFakeTableName(i);
                const fakeFieldName = generateRandomFieldName();
                
                // 创建假表
                await pool.execute(`
                    CREATE TABLE ${fakeTableName} (
                        id INT PRIMARY KEY AUTO_INCREMENT,
                        ${fakeFieldName} VARCHAR(100) NOT NULL
                    )
                `);
                
                // 插入假flag数据
                await pool.execute(`
                    INSERT INTO ${fakeTableName} (${fakeFieldName}) VALUES
                    ('FLAG{FAKE_FLAG_DO_NOT_SUBMIT_${i}_${j}}')
                `);
                
                console.log(`靶场${i}的假表${j+1}：${fakeTableName}，字段名：${fakeFieldName}`);
            }
        }
        
        // 保存flag配置到文件，供后续使用
        const flagConfigPath = path.join(__dirname, 'data', 'flag_config.json');
        fs.writeFileSync(flagConfigPath, JSON.stringify(flagConfig, null, 2));
        console.log('✅ 已保存flag配置到文件:', flagConfigPath);
        
        console.log('所有靶场表和测试数据创建成功');
        console.log('✅ 已使用用户指定的root账户和密码');
        console.log('✅ 每个靶场都有独立的表结构');
        console.log('✅ 表结构：users_1到users_5（3个字段），flag_1到flag_5（2个字段）');
        
        await pool.end();
    } catch (err) {
        console.error('创建表和测试数据错误:', err.message);
        if (pool) {
            await pool.end();
        }
    }
}

// 执行MySQL查询的辅助函数
async function executeMysqlQuery(query, params = [], targetId = null, ip = 'unknown', username = 'unknown') {
    let pool = null;
    
    try {
        // 跨靶场访问检测
        if (targetId) {
            const crossTargetTables = detectCrossTargetAccess(query, targetId);
            if (crossTargetTables.length > 0) {
                const details = `跨靶场访问检测到：${crossTargetTables.join(', ')} - SQL语句: ${query}`;
                addOperationRecord(ip, targetId, '跨靶场访问', details, true, username);
            }
        }
        
        // 创建连接池
        pool = mysql.createPool({
            ...mysqlConfig,
            connectionLimit: 5,
            waitForConnections: true,
            queueLimit: 0
        });
        
        // 执行查询
        let [results] = await pool.query(query, params);
        
        // 关闭连接池
        await pool.end();
        
        return results;
    } catch (err) {
        console.error('MySQL查询错误:', err.message);
        console.error('错误代码:', err.code);
        console.error('查询语句:', query);
        
        // 记录错误日志
        addOperationRecord(ip, targetId, '查询错误', `错误: ${err.message} - SQL语句: ${query}`, true, username);
        
        // 关闭连接池
        if (pool) {
            try {
                await pool.end();
            } catch (endErr) {
                console.error('关闭连接池错误:', endErr.message);
            }
        }
        
        // 重新抛出错误，让调用者处理
        throw err;
    }
}

// 初始化数据库时添加权限检查
async function checkMysqlPermissions() {
    let pool = null;
    
    try {
        pool = mysql.createPool({
            ...mysqlConfig,
            connectionLimit: 5,
            waitForConnections: true,
            queueLimit: 0
        });
        
        // 检查是否有访问information_schema的权限
        await pool.query('SELECT 1 FROM information_schema.tables LIMIT 1');
        console.log('✅ MySQL用户有访问information_schema的权限');
        
        // 检查是否有创建和删除表的权限
        await pool.query('CREATE TABLE IF NOT EXISTS permission_test (id INT)');
        await pool.query('DROP TABLE IF EXISTS permission_test');
        console.log('✅ MySQL用户有创建和删除表的权限');
        
        await pool.end();
        return true;
    } catch (err) {
        console.error('❌ MySQL权限检查失败:', err.message);
        if (pool) {
            await pool.end();
        }
        return false;
    }
}

// 重新生成所有靶场的flag值
async function regenerateAllFlags() {
    try {
        console.log('🔄 开始重新生成所有靶场的flag值...');
        
        // 读取flag配置文件
        const flagConfigPath = path.join(__dirname, 'data', 'flag_config.json');
        if (!fs.existsSync(flagConfigPath)) {
            console.error('❌ 未找到flag配置文件');
            return false;
        }
        
        const flagConfig = JSON.parse(fs.readFileSync(flagConfigPath, 'utf8'));
        
        // 创建数据库连接池
        const pool = mysql.createPool({
            ...mysqlConfig,
            connectionLimit: 5,
            waitForConnections: true,
            queueLimit: 0
        });
        
        // 遍历每个靶场，重新生成flag值
        for (let targetId = 1; targetId <= 5; targetId++) {
            const targetConfig = flagConfig[targetId];
            
            if (targetConfig) {
                const { tableName, fieldName } = targetConfig;
                
                // 生成新的随机flag值，使用随机格式
                const randomString = Math.random().toString(36).substring(2, 15) + Math.random().toString(36).substring(2, 15);
                
                // 简单的哈希生成（替代Buffer.hash）
                let hash = 0;
                for (let i = 0; i < randomString.length; i++) {
                    const char = randomString.charCodeAt(i);
                    hash = ((hash << 5) - hash) + char;
                    hash = hash & hash;
                }
                const hashString = Math.abs(hash).toString(16).toUpperCase();
                
                // 随机选择一种flag格式
                const initFlagFormats = [
                    `FLAG{${randomString.toUpperCase()}}`,
                    `FLAG{${randomString.toUpperCase()}_${targetId}}`,
                    `FLAG{DYNAMIC_${targetId}_${hashString}}`,
                    `FLAG{SQL_INJECTION_${targetId}_${hashString}}`,
                    `FLAG{CHALLENGE_${randomString.toUpperCase()}}`,
                    `FLAG{CTF_${hashString}_${targetId}}`,
                    `FLAG{RANDOM_${hashString}}`,
                    `FLAG{SECRET_${randomString.toUpperCase()}}`,
                    `FLAG{HASH_${hashString}}`
                ];
                
                const initFormatIndex = Math.floor(Math.random() * initFlagFormats.length);
                const newFlag = initFlagFormats[initFormatIndex];
                
                // 更新数据库中的flag值
                await pool.execute(
                    `UPDATE ${tableName} SET ${fieldName} = ?`,
                    [newFlag]
                );
                
                console.log(`✅ 靶场${targetId}的flag已更新为: ${newFlag}`);
            }
        }
        
        // 关闭连接池
        await pool.end();
        
        console.log('✅ 所有靶场的flag值已重新生成');
        return true;
    } catch (err) {
        console.error('❌ 重新生成flag值错误:', err.message);
        return false;
    }
}

// 获取指定靶场的当前flag
async function getTargetFlag(targetId) {
    try {
        // 验证targetId是有效的数字，防止SQL注入
        const numericTargetId = parseInt(targetId);
        if (isNaN(numericTargetId) || numericTargetId < 1 || numericTargetId > 5) {
            console.error('无效的靶场ID:', targetId);
            return null;
        }
        
        // 读取flag配置文件
        const flagConfigPath = path.join(__dirname, 'data', 'flag_config.json');
        if (!fs.existsSync(flagConfigPath)) {
            console.error('未找到flag配置文件');
            return null;
        }
        
        const flagConfig = JSON.parse(fs.readFileSync(flagConfigPath, 'utf8'));
        const targetConfig = flagConfig[numericTargetId];
        
        if (!targetConfig) {
            console.error('未找到靶场配置:', numericTargetId);
            return null;
        }
        
        const { tableName, fieldName } = targetConfig;
        
        // 构建安全的查询语句，使用正确的随机表名和字段名
        const query = `SELECT ${fieldName} FROM ${tableName} LIMIT 1`;
        const results = await executeMysqlQuery(query);
        return results.length > 0 ? results[0][fieldName] : null;
    } catch (err) {
        console.error('获取靶场flag错误:', err.message);
        return null;
    }
}

// 统一CSS样式
const sqlInjectionCSS = `
    <style>
        /* 全局样式重置和基础设置 */
        * {
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }
        
        /* 黑色背景 */
        body {
            font-family: 'Courier New', Courier, monospace;
            background: #000000;
            color: #00ff00;
            line-height: 1.6;
            min-height: 100vh;
            padding: 20px;
        }
        
        /* 容器样式 */
        .container {
            max-width: 800px;
            margin: 0 auto;
            padding: 20px;
        }
        
        /* 标题样式 */
        h1 {
            color: #00ff00;
            margin-bottom: 20px;
            font-size: 1.8rem;
            font-weight: bold;
        }
        
        /* 信息文本样式 */
        .info-text {
            margin: 10px 0;
            font-size: 16px;
            color: #00ff00;
        }
        
        /* 表单样式 */
        form {
            margin-top: 20px;
        }
        
        /* 输入框样式 */
        input[type="text"] {
            width: 100%;
            padding: 10px;
            margin: 10px 0;
            border: 1px solid #00ff00;
            border-radius: 0;
            font-size: 16px;
            background: #000000;
            color: #00ff00;
            font-family: 'Courier New', Courier, monospace;
        }
        
        input[type="text"]:focus {
            outline: none;
            border-color: #00ffff;
            box-shadow: 0 0 5px #00ffff;
        }
        
        /* 按钮样式 */
        input[type="submit"], input[type="button"] {
            background: #00ff00;
            color: #000000;
            border: 1px solid #00ff00;
            padding: 10px 20px;
            font-size: 16px;
            border-radius: 0;
            cursor: pointer;
            font-family: 'Courier New', Courier, monospace;
            font-weight: bold;
            margin-right: 10px;
            margin-top: 10px;
        }
        
        input[type="submit"]:hover, input[type="button"]:hover {
            background: #000000;
            color: #00ff00;
            border: 1px solid #00ff00;
        }
        
        /* 登录信息样式 */
        .login-info {
            margin: 20px 0;
            padding: 10px;
            background: transparent;
        }
        
        /* SQL语句样式 */
        .sql-statement {
            margin: 10px 0;
            padding: 10px;
            background: transparent;
            color: #ffff00;
            font-family: 'Courier New', Courier, monospace;
        }
        
        /* 成功消息样式 */
        .success {
            color: #00ff00;
            font-weight: bold;
            margin: 15px 0;
            padding: 10px;
            background: transparent;
        }
        
        /* 错误消息样式 */
        .error {
            color: #ff0000;
            font-weight: bold;
            margin: 15px 0;
            padding: 10px;
            background: transparent;
        }
        
        /* 靶场描述样式 */
        .target-description {
            margin-bottom: 20px;
            padding: 15px;
            background: transparent;
        }
        
        /* 底部版权信息 */
        .footer {
            margin-top: 30px;
            font-size: 12px;
            color: #666666;
            text-align: center;
        }
        
        /* 查询代码样式 */
        .query {
            background: transparent;
            padding: 10px;
            margin: 10px 0;
            color: #ffff00;
            font-family: 'Courier New', Courier, monospace;
            font-size: 14px;
        }
        
        /* 靶场信息样式 */
        .target-info {
            margin-bottom: 20px;
            padding: 15px;
            background: transparent;
        }
        
        /* 难度标签样式 */
        .difficulty {
            display: inline-block;
            padding: 5px 15px;
            margin-right: 10px;
            background: #00ff00;
            color: #000000;
            font-weight: bold;
            font-size: 12px;
        }
        
        /* 查询结果样式 */
        .query-results {
            margin: 20px 0;
            padding: 15px;
            background: transparent;
        }
        
        .result-row {
            margin: 10px 0;
            padding: 10px;
            border: 1px solid #00ff00;
        }
        
        .result-field {
            margin: 5px 0;
            font-size: 16px;
            color: #00ff00;
        }
    </style>
`;

// 生成动态Flag的函数
function generateDynamicFlag(targetId, userIdentifier) {
    // 支持多种flag格式，避免固定格式被猜测
    const flagFormats = [
        // 基础格式
        "FLAG{%s}",
        "FLAG{%s_%d}",
        "FLAG{DYNAMIC_%d_%s}",
        
        // 多样化格式
        "FLAG{SQL_INJECTION_%s_%d}",
        "FLAG{CHALLENGE_%d_%s}",
        "FLAG{CTF_%s_%d}",
        "FLAG{INJECT_%d_%s}",
        "FLAG{VULNERABILITY_%s_%d}",
        
        // 无靶场ID格式
        "FLAG{RANDOM_%s}",
        "FLAG{SECRET_%s}",
        "FLAG{HASH_%s}",
        "FLAG{TOKEN_%s}",
        "FLAG{KEY_%s}"
    ];
    
    // 使用靶场ID、用户标识符、当前毫秒时间戳和随机数生成动态flag
    const now = Date.now(); // 当前毫秒时间戳
    const random = Math.floor(Math.random() * 1000000); // 随机数
    const secret = 'sql_injection_dynamic_flag_secret_key';
    const data = `${secret}_${targetId}_${userIdentifier}_${now}_${random}`;

    // 简单的哈希生成（实际生产环境建议使用更安全的算法）
    let hash = 0;
    for (let i = 0; i < data.length; i++) {
        const char = data.charCodeAt(i);
        hash = ((hash << 5) - hash) + char;
        hash = hash & hash; // 转换为32位整数
    }
    
    // 生成随机字符串
    const randomString1 = Math.random().toString(36).substring(2, 12).toUpperCase();
    const randomString2 = Math.random().toString(36).substring(2, 8).toUpperCase();
    const hashString = Math.abs(hash).toString(16).toUpperCase();
    
    // 随机选择一种格式
    const formatIndex = Math.floor(Math.random() * flagFormats.length);
    let flag;
    
    // 根据选择的格式生成flag
    switch (formatIndex) {
        case 0: // FLAG{%s}
            flag = `FLAG{${hashString}}`;
            break;
        case 1: // FLAG{%s_%d}
            flag = `FLAG{${randomString1}_${targetId}}`;
            break;
        case 2: // FLAG{DYNAMIC_%d_%s}
            flag = `FLAG{DYNAMIC_${targetId}_${hashString}}`;
            break;
        case 3: // FLAG{SQL_INJECTION_%s_%d}
            flag = `FLAG{SQL_INJECTION_${randomString1}_${targetId}}`;
            break;
        case 4: // FLAG{CHALLENGE_%d_%s}
            flag = `FLAG{CHALLENGE_${targetId}_${randomString2}}`;
            break;
        case 5: // FLAG{CTF_%s_%d}
            flag = `FLAG{CTF_${hashString}_${targetId}}`;
            break;
        case 6: // FLAG{INJECT_%d_%s}
            flag = `FLAG{INJECT_${targetId}_${randomString1}}`;
            break;
        case 7: // FLAG{VULNERABILITY_%s_%d}
            flag = `FLAG{VULNERABILITY_${randomString2}_${targetId}}`;
            break;
        case 8: // FLAG{RANDOM_%s}
            flag = `FLAG{RANDOM_${hashString}}`;
            break;
        case 9: // FLAG{SECRET_%s}
            flag = `FLAG{SECRET_${randomString1}}`;
            break;
        case 10: // FLAG{HASH_%s}
            flag = `FLAG{HASH_${hashString}}`;
            break;
        case 11: // FLAG{TOKEN_%s}
            flag = `FLAG{TOKEN_${randomString2}}`;
            break;
        case 12: // FLAG{KEY_%s}
            flag = `FLAG{KEY_${hashString}}`;
            break;
        default:
            flag = `FLAG{${hashString}}`;
    }

    // 添加生成动态flag的日志
    console.log(`📝 生成动态flag：targetId=${targetId}, userIdentifier=${userIdentifier}, now=${now}, random=${random}, formatIndex=${formatIndex}, flag=${flag}`);

    return flag;
}

// SQL注入靶场路由 - 使用可选JWT验证中间件，既能记录登录用户信息，又允许未登录用户访问
for (let targetId = 1; targetId <= 5; targetId++) {
    app.get(`/sql_injection/target${targetId}`, optionalAuthenticateToken, async (req, res) => {
        const id = req.query.id;
        const userIP = req.ip || '127.0.0.1'; // 获取用户IP作为标识符
        
        // 获取当前登录用户，处理req.user可能不存在的情况
        let user = null;
        let username = 'unknown';
        if (req.user && req.user.id) {
            user = await User.findOne({ where: { id: req.user.id } });
            if (user) {
                username = user.username;
            }
        } else {
            // 尝试从cookie获取JWT编码的学号
            if (req.cookies && req.cookies.student_id) {
                try {
                    // 使用JWT密钥解码学号
                    const decoded = jwt.verify(req.cookies.student_id, 'sqlflag');
                    // 提取学号
                    username = decoded.student_id;
                } catch (err) {
                    console.error('解析JWT cookie错误:', err.message);
                    username = 'unknown';
                }
            }
        }
        
        // 构建对应的题目ID，确保与problems.json中的实际ID格式一致
        const problemId = `sql-00${targetId}`;
        
        // 检查用户是否已经解决了该题目（所有用户都需要检查，包括未登录用户）
        let canAccess = true;
        
        // 检查登录用户
        if (user) {
            const solvedProblems = user.solved_problems || [];
            if (solvedProblems.includes(problemId)) {
                // 用户已经解决了该题目，禁止再次访问靶场
                console.log(`🚫 用户${username}试图访问已解决的靶场${targetId}，被禁止`);
                res.status(403).send(`
                    <!DOCTYPE html>
                    <html lang="zh-CN">
                    <head>
                        <meta charset="UTF-8">
                        <meta name="viewport" content="width=device-width, initial-scale=1.0">
                        <title>访问被禁止</title>
                        <style>
                            body {
                                font-family: 'Courier New', monospace;
                                background: #000;
                                color: #ff0000;
                                display: flex;
                                justify-content: center;
                                align-items: center;
                                height: 100vh;
                                margin: 0;
                            }
                            .container {
                                text-align: center;
                                border: 2px solid #ff0000;
                                padding: 50px;
                                box-shadow: 0 0 20px #ff0000;
                            }
                            h1 {
                                font-size: 3em;
                                margin-bottom: 20px;
                                text-shadow: 0 0 10px #ff0000;
                            }
                            p {
                                font-size: 1.2em;
                                margin-bottom: 10px;
                            }
                        </style>
                    </head>
                    <body>
                        <div class="container">
                            <h1>🚫 访问被禁止</h1>
                            <p>您已经成功解决了该靶场题目</p>
                            <p>禁止再次访问，请继续挑战其他靶场</p>
                            <p>用户名: ${username}</p>
                            <p>靶场: 靶场${targetId}</p>
                            <p>请勿卡bug，谢谢配合！</p>
                        </div>
                    </body>
                    </html>
                `);
                return;
            }
        }
        
        // 检查未登录用户（使用cookie）
        else if (req.cookies && req.cookies.solved_problems) {
            try {
                const solvedProblems = JSON.parse(req.cookies.solved_problems);
                if (solvedProblems.includes(problemId)) {
                    // 未登录用户已经解决了该题目，禁止再次访问靶场
                    console.log(`🚫 未登录用户(${username})试图访问已解决的靶场${targetId}，被禁止`);
                    res.status(403).send(`
                        <!DOCTYPE html>
                        <html lang="zh-CN">
                        <head>
                            <meta charset="UTF-8">
                            <meta name="viewport" content="width=device-width, initial-scale=1.0">
                            <title>访问被禁止</title>
                            <style>
                                body {
                                    font-family: 'Courier New', monospace;
                                    background: #000;
                                    color: #ff0000;
                                    display: flex;
                                    justify-content: center;
                                    align-items: center;
                                    height: 100vh;
                                    margin: 0;
                                }
                                .container {
                                    text-align: center;
                                    border: 2px solid #ff0000;
                                    padding: 50px;
                                    box-shadow: 0 0 20px #ff0000;
                                }
                                h1 {
                                    font-size: 3em;
                                    margin-bottom: 20px;
                                    text-shadow: 0 0 10px #ff0000;
                                }
                                p {
                                    font-size: 1.2em;
                                    margin-bottom: 10px;
                                }
                            </style>
                        </head>
                        <body>
                            <div class="container">
                                <h1>🚫 访问被禁止</h1>
                                <p>您已经成功解决了该靶场题目</p>
                                <p>禁止再次访问，请继续挑战其他靶场</p>
                                <p>用户名: ${username}</p>
                                <p>靶场: 靶场${targetId}</p>
                                <p>请勿卡bug，谢谢配合！</p>
                            </div>
                        </body>
                        </html>
                    `);
                    return;
                }
            } catch (err) {
                console.error('解析cookie中的solved_problems错误:', err.message);
            }
        }
    
        console.log('📝 最终确定的username:', username);
        
        // 定义靶场名称映射
        const targetNames = {
            1: '靶场1：简单字符串注入',
            2: '靶场2：数字型注入',
            3: '靶场3：报错注入',
            4: '靶场4：布尔盲注',
            5: '靶场5：时间盲注'
        };
        
        // 记录靶场访问，使用具体的靶场名称
        addOperationRecord(userIP, targetId, '访问靶场', `参数: ${id || '无'}`, false, username);
        
        // 读取当前靶场的flag配置
        let flagTableName = `flag_${targetId}`; // 默认值
        let flagFieldName = 'flag_value'; // 默认值
        try {
            const flagConfigPath = path.join(__dirname, 'data', 'flag_config.json');
            if (fs.existsSync(flagConfigPath)) {
                const flagConfig = JSON.parse(fs.readFileSync(flagConfigPath, 'utf8'));
                const targetConfig = flagConfig[targetId];
                if (targetConfig) {
                    flagTableName = targetConfig.tableName;
                    flagFieldName = targetConfig.fieldName;
                }
                console.log(`靶场${targetId}的flag表名为：${flagTableName}，字段名为：${flagFieldName}`);
            }
        } catch (err) {
            console.error('读取flag配置错误:', err.message);
            addOperationRecord(userIP, targetId, '配置错误', `错误: ${err.message}`, true, username);
        }
        
        // 检查是否是靶场的首次点击
        const isFirstClick = !firstClickTracker.has(targetId);
        if (isFirstClick) {
            // 首次点击，生成新的动态flag
            console.log(`🔄 靶场${targetId}首次被访问，生成新的动态flag`);
            
            // 生成动态flag
            const userIdentifier = req.user ? req.user.id : userIP;
            const dynamicFlag = generateDynamicFlag(targetId, userIdentifier);
            
            // 更新靶场的flag值
            try {
                const updateFlagQuery = `UPDATE ${flagTableName} SET ${flagFieldName} = ? WHERE 1 = 1`;
                await executeMysqlQuery(updateFlagQuery, [dynamicFlag], targetId, userIP, username);
                console.log(`✅ 靶场${targetId}的flag已更新为：${dynamicFlag}`);
                
                // 记录首次点击操作
                addOperationRecord(userIP, targetId, '首次访问', `靶场${targetId}首次被访问，已生成新flag`, false, username);
                
                // 标记该靶场已被首次点击
                firstClickTracker.set(targetId, true);
            } catch (err) {
                console.error(`❌ 更新靶场${targetId}的flag时出错：`, err.message);
                addOperationRecord(userIP, targetId, '配置错误', `更新flag时出错：${err.message}`, true, username);
            }
        } else {
            console.log(`靶场${targetId}访问，使用现有flag，表名：${flagTableName}，字段名：${flagFieldName}`);
        }
        
        let html = `
            <!DOCTYPE html>
            <html lang="zh-CN">
            <head>
                <meta charset="UTF-8">
                <meta name="viewport" content="width=device-width, initial-scale=1.0">
                <title>SQL注入靶场${targetId}：${targetId === 1 ? '简单字符串注入' : targetId === 2 ? '数字型注入' : targetId === 3 ? '报错注入' : targetId === 4 ? '布尔盲注' : targetId === 5 ? '时间盲注' : '时间盲注'}</title>
                ${sqlInjectionCSS}
            </head>
            <body>
                <div class="container">
                    <h1>SQL注入靶场${targetId}：${targetId === 1 ? '简单字符串注入' : targetId === 2 ? '数字型注入' : targetId === 3 ? '报错注入' : targetId === 4 ? '布尔盲注' : targetId === 5 ? '时间盲注' : '时间盲注'}</h1>
                    <div class="target-info">
                        <span class="difficulty ${targetId <= 2 ? 'easy' : targetId <= 5 ? 'medium' : 'hard'}">${targetId <= 2 ? '简单' : targetId <= 5 ? '中等' : '困难'}</span>
                        <p>目标：从MySQL数据库中获取flag</p>
                        <p>描述：这是一个${targetId === 1 ? '基础的字符串拼接注入靶场' : targetId === 2 ? '数字型SQL注入靶场' : targetId === 3 ? '报错注入靶场' : targetId === 4 ? '布尔盲注靶场' : targetId === 5 ? '时间盲注靶场' : '时间盲注靶场'}</p>
                    </div>
        `;
        
        if (id) {
            // 构建查询语句，使用字符串拼接而非嵌套模板字符串避免语法错误
            let baseQuery;
            let htmlOutput = '';
            
            if (targetId === 4) {
                // 布尔盲注靶场：恢复原有的查询结构，但改进错误处理
                // 这样可以处理包含引号和复杂逻辑的payload
                baseQuery = `SELECT * FROM users_${targetId} WHERE username = '${id}'`;
            } else if (targetId === 1) {
                baseQuery = `SELECT * FROM users_${targetId} WHERE username = '${id}'`;
            } else {
                baseQuery = `SELECT * FROM users_${targetId} WHERE id = ${id}`;
            }
            
            const query = baseQuery;
            
            // 记录注入操作
            addOperationRecord(userIP, targetId, 'SQL注入', `SQL语句: ${query}`, false, username);
            
            let results = [];
            
            try {
                // 直接执行查询，不处理测试步骤
                results = await executeMysqlQuery(query, [], targetId, userIP, username);
                
                // 根据靶场类型显示不同的输出
                if (targetId === 4) {
                    // 布尔盲注靶场（sql-004）：只返回布尔状态，不显示具体内容
                    html += `<div class="sql-statement">布尔盲注查询结果：</div>`;
                    if (results.length > 0) {
                        // 条件为真，显示成功信息
                        html += `<div class="info-text" style="color: #00ff00;">✅ 条件为真，找到匹配记录</div>`;
                    } else {
                        // 条件为假，显示失败信息
                        html += `<div class="info-text" style="color: #ff0000;">❌ 条件为假，未找到匹配记录</div>`;
                    }
                    
                    // 检测是否直接获取到flag（例如通过union注入）
                    if (results.length > 0) {
                        for (const row of results) {
                            for (const [key, value] of Object.entries(row)) {
                                if (typeof value === 'string' && value.startsWith('FLAG{')) {
                                    addOperationRecord(userIP, targetId, '获取flag', `flag: ${value}`, true, username);
                                    // 布尔盲注靶场也允许直接获取flag
                                    html += `<div class="query-results">`;
                                    html += `<div class="info-text">共找到 ${results.length} 条结果</div>`;
                                    html += `<div class="result-row">`;
                                    html += `<div class="result-field"><strong>${key}:</strong> ${value}</div>`;
                                    html += `</div>`;
                                    html += `</div>`;
                                }
                            }
                        }
                    }
                } else {
                    // 其他靶场：显示完整的SQL语句和查询结果
                    html += `<div class="sql-statement">Your sql statement is ${query}</div>`;
                    
                    // 显示查询结果
                    if (results.length > 0) {
                        html += `<h3>查询结果：</h3>`;
                        html += `<div class="query-results">`;
                        html += `<div class="info-text">共找到 ${results.length} 条结果</div>`;
                        results.forEach(row => {
                            html += `<div class="result-row">`;
                            for (const [key, value] of Object.entries(row)) {
                                html += `<div class="result-field"><strong>${key}:</strong> ${value}</div>`;
                                // 检测是否包含flag
                                if (typeof value === 'string' && value.startsWith('FLAG{')) {
                                    addOperationRecord(userIP, targetId, '获取flag', `flag: ${value}`, true, username);
                                }
                            }
                            html += `</div>`;
                        });
                        html += `</div>`;
                    } else {
                        html += `<div class="info-text">未找到查询结果</div>`;
                    }
                }
                
                // 保留时间盲注的延迟效果，用于演示时间盲注
                if (targetId === 5) {
                    const timeBlindPatterns = ["sleep\(", "benchmark\(", "waitfor delay ", "pg_sleep\("];
                    const hasTimeBlind = timeBlindPatterns.some(pattern => id.toLowerCase().includes(pattern));
                    
                    // 模拟时间延迟，支持时间盲注
                    if (hasTimeBlind) {
                        await new Promise(resolve => setTimeout(resolve, 1000));
                    }
                }
            } catch (err) {
                console.error('数据库查询错误：', err);
                
                // 根据靶场类型显示不同的错误信息
                if (targetId === 4) {
                    // 布尔盲注靶场：智能错误处理，支持各种布尔条件
                    html += `<div class="sql-statement">布尔盲注查询结果：</div>`;
                    
                    // 智能判断布尔条件：
                    // 1. 检查永真条件
                    // 2. 检查常见的布尔比较
                    // 3. 支持函数调用
                    
                    // 永真条件列表
                    const trueConditions = [
                        " OR 1=1 ", " OR 1 = 1 ", " OR '1'='1' ", " OR '1' = '1' ",
                        " OR 1==1 ", " OR 'a'='a' ", " OR TRUE "
                    ];
                    
                    // 永假条件列表
                    const falseConditions = [
                        " OR 1=0 ", " OR 1 = 0 ", " OR '1'='0' ", " OR '1' = '0' ",
                        " OR 1==0 ", " OR 'a'='b' ", " OR FALSE "
                    ];
                    
                    // 检查是否包含永真条件
                    const hasTrueCondition = trueConditions.some(condition => query.includes(condition));
                    
                    // 检查是否包含永假条件
                    const hasFalseCondition = falseConditions.some(condition => query.includes(condition));
                    
                    // 检查是否为SUBSTRING函数调用
                    const hasSubstring = query.includes("SUBSTRING(");
                    
                    // 检查是否为EXISTS函数调用
                    const hasExists = query.includes("EXISTS(");
                    
                    // 检查是否为其他特殊函数调用（无比较运算符）
                    const specialFunctions = ["COUNT(", "LENGTH(", "CHAR_LENGTH(", "ASCII(", "DATABASE(", "VERSION("];
                    const hasSpecialFunction = specialFunctions.some(func => query.includes(func));
                    
                    // 检查是否为函数调用的布尔比较
                    const hasFunctionCompare = (query.includes("(") && query.includes(")")) && 
                                           (query.includes("=") || query.includes(">") || query.includes("<"));
                    
                    // 智能判断逻辑
                    let isConditionTrue = false;
                    
                    if (hasTrueCondition) {
                        isConditionTrue = true;
                    } else if (hasFalseCondition) {
                        isConditionTrue = false;
                    } else if (hasExists) {
                        // 对于EXISTS函数调用，假设它是真的
                        isConditionTrue = true;
                    } else if (hasSubstring || hasSpecialFunction || hasFunctionCompare) {
                        // 对于其他函数调用，假设它是真的
                        isConditionTrue = true;
                    }
                    
                    if (isConditionTrue) {
                        // 条件为真，返回成功信息
                        html += `<div class="info-text" style="color: #00ff00;">✅ 条件为真，找到匹配记录</div>`;
                    } else {
                        // 条件为假，返回失败信息
                        html += `<div class="error" style="color: #ff0000;">❌ 条件为假，查询执行失败</div>`;
                    }
                } else {
                    // 其他靶场：显示详细错误信息
                    html += `<p class="error">数据库查询错误：${err.message}</p>`;
                    html += `<p class="error">错误详情：${err.stack}</p>`;
                }
            }
        }
        
        // 添加定期检查机制，当用户提交正确flag后，立即关闭靶场网站
        html += `
                <!-- 定期检查机制 -->
                <script>
                    // 定义检查间隔（毫秒）
                    const CHECK_INTERVAL = 500; // 每500毫秒检查一次，更频繁的检查确保及时发现已解决的问题
                    
                    // 定义靶场对应的题目ID
                    const problemId = "sql-00" + targetId;
                    
                    // 获取JWT token
                    function getJwtToken() {
                        // 从cookie获取token
                        const cookie = document.cookie;
                        const match = cookie.match(/token=([^;]+)/);
                        return match ? match[1] : null;
                    }
                    
                    // 更严格的禁用所有操作
                    function disableAllOperations() {
                        console.log('🔒 严格禁用所有靶场操作');
                        
                        // 1. 添加全屏遮罩，无论页面结构如何都能显示
                        const forbiddenDiv = document.createElement('div');
                        forbiddenDiv.id = 'forbidden-overlay';
                        forbiddenDiv.style.cssText = 
                            'position: fixed; ' +
                            'top: 0; ' +
                            'left: 0; ' +
                            'width: 100%; ' +
                            'height: 100%; ' +
                            'background: rgba(0, 0, 0, 0.9); ' +
                            'color: #ff0000; ' +
                            'font-size: 24px; ' +
                            'font-weight: bold; ' +
                            'display: flex; ' +
                            'align-items: center; ' +
                            'justify-content: center; ' +
                            'z-index: 999999; ' +
                            'text-align: center; ' +
                            'padding: 20px; ' +
                            'font-family: "Courier New", monospace; ' +
                            'border: 5px solid #ff0000; ' +
                            'box-shadow: 0 0 50px #ff0000;';
                        forbiddenDiv.innerHTML = '<div><h1>🚫 访问被禁止 🚫</h1><p>您已经成功解决了该靶场问题</p><p>禁止进行任何操作</p><p>页面将在3秒后自动关闭</p><p>靶场ID: ' + targetId + '</p><p>题目ID: ' + problemId + '</p></div>';
                        
                        // 确保遮罩层被添加到body
                        document.body.appendChild(forbiddenDiv);
                        
                        // 2. 禁用所有输入元素
                        const inputElements = document.querySelectorAll('input, textarea, select, button');
                        inputElements.forEach(element => {
                            element.disabled = true;
                            element.style.display = 'none';
                        });
                        
                        // 3. 禁用所有链接
                        const linkElements = document.querySelectorAll('a');
                        linkElements.forEach(link => {
                            link.style.pointerEvents = 'none';
                            link.style.color = '#666';
                            link.style.textDecoration = 'none';
                            link.removeAttribute('href');
                        });
                        
                        // 4. 禁用右键菜单
                        document.addEventListener('contextmenu', (e) => {
                            e.preventDefault();
                            return false;
                        });
                        
                        // 5. 禁用键盘事件
                        document.addEventListener('keydown', (e) => {
                            e.preventDefault();
                            return false;
                        });
                        
                        // 6. 禁用鼠标事件
                        document.addEventListener('click', (e) => {
                            e.preventDefault();
                            return false;
                        });
                        
                        // 7. 禁用滚动
                        document.body.style.overflow = 'hidden';
                        
                        // 8. 禁用选择文本
                        document.body.style.userSelect = 'none';
                        document.body.style.webkitUserSelect = 'none';
                        document.body.style.mozUserSelect = 'none';
                        document.body.style.msUserSelect = 'none';
                        
                        // 9. 3秒后自动关闭窗口
                        setTimeout(() => {
                            console.log('⏰ 自动关闭窗口');
                            window.close();
                            
                            // 如果无法关闭窗口（浏览器安全限制），则跳转到题目列表页面
                            setTimeout(() => {
                                window.location.href = '/problem_solve.html';
                            }, 500);
                        }, 3000);
                    }
                    
                    // 检查用户是否已经解决了该问题
                    async function checkIfSolved() {
                        try {
                            const token = getJwtToken();
                            if (!token) {
                                console.log('未找到JWT token，跳过检查');
                                return;
                            }
                            
                            // 获取当前用户信息
                            const response = await fetch((window.API_BASE_URL || 'http://localhost:3003/api') + '/user', {
                                headers: {
                                    'Authorization': 'Bearer ' + token
                                }
                            });
                            
                            if (response.ok) {
                                const user = await response.json();
                                const solvedProblems = user.solvedProblems || [];
                                
                                if (solvedProblems.includes(problemId)) {
                                    console.log('🎉 检测到该问题已解决，即将禁用所有操作');
                                    
                                    // 禁用所有输入和操作
                                    disableAllOperations();
                                }
                            }
                        } catch (error) {
                            console.error('检查问题状态失败:', error);
                        }
                    }
                    
                    // 立即执行一次检查
                    checkIfSolved();
                    
                    // 开始定期检查
                    const checkIntervalId = setInterval(checkIfSolved, CHECK_INTERVAL);
                    
                    // 页面关闭时清除定时器
                    window.addEventListener('beforeunload', () => {
                        clearInterval(checkIntervalId);
                    });
                    
                    console.log('🔍 靶场检查机制已启动，每' + CHECK_INTERVAL + '毫秒检查一次');
                </script>
            </body>
            </html>
        `;
        
        res.send(html);
    });
}

// API路由 - 主系统和限时考试系统共享

// 用户注册
app.post('/api/register', async (req, res) => {
    try {
        const { username, password, role = 'student' } = req.body;
        
        if (!username || !password) {
            return res.status(400).json({ error: '用户名和密码不能为空' });
        }
        
        if (password.length < 6) {
            return res.status(400).json({ error: '密码长度至少为6位' });
        }
        
        // 注册限制：只允许注册学生账户
        if (role !== 'student') {
            return res.status(403).json({ error: '只允许注册学生账户' });
        }
        
        // 检查用户名是否已存在
        const existingUser = await User.findOne({ where: { username } });
        if (existingUser) {
            return res.status(400).json({ error: '用户名已存在' });
        }
        
        // 密码加密
        const hashedPassword = await bcrypt.hash(password, 10);
        
        // 直接创建新用户，不使用旧的saveUsers逻辑
        const newUser = await User.create({
            id: Date.now().toString(),
            username,
            password: hashedPassword,
            role,
            solved_problems: [],
            score: 0,
            registered_at: new Date()
        });
        
        // 生成JWT令牌
        const token = jwt.sign({ id: newUser.id, username }, JWT_SECRET, { expiresIn: '24h' });
        
        res.status(201).json({
            message: '注册成功',
            token,
            user: {
                id: newUser.id,
                username,
                role,
                registeredAt: newUser.registeredAt,
                solvedProblems: newUser.solvedProblems,
                score: newUser.score
            }
        });
    } catch (error) {
        console.error('注册错误:', error);
        // 只返回通用错误信息，不暴露敏感信息
        res.status(500).json({ error: '服务器内部错误' });
    }
});

// 用户登录
app.post('/api/login', async (req, res) => {
    try {
        const { username, password } = req.body;
        
        if (!username || !password) {
            return res.status(400).json({ error: '用户名和密码不能为空' });
        }
        
        const users = await getUsers();
        const user = users.find(u => u.username === username);
        
        if (!user) {
            return res.status(401).json({ error: '用户名或密码错误' });
        }
        
        // 验证密码
        const isPasswordValid = await bcrypt.compare(password, user.password);
        
        if (!isPasswordValid) {
            return res.status(401).json({ error: '用户名或密码错误' });
        }
        
        // 生成JWT令牌
        const token = jwt.sign({ id: user.id, username: user.username, role: user.role }, JWT_SECRET, { expiresIn: '24h' });
        
        // 获取用户IP地址
        const userIP = req.ip || req.socket.remoteAddress || 'unknown';
        
        // 将用户IP添加到活跃IP集合
        activeIPs.add(userIP);
        
        // 记录用户登录操作
        addOperationRecord(userIP, 'system', '用户登录', `用户 ${username} 成功登录系统`, false, username);
        
        res.json({
            success: true,
            message: '登录成功',
            token,
            user: {
                id: user.id,
                username: user.username,
                role: user.role,
                score: user.score || 0,
                solvedProblems: user.solved_problems || [],
                registeredAt: user.registered_at || user.registeredAt
            }
        });
    } catch (error) {
        console.error('登录错误:', error);
        // 只返回通用错误信息，不暴露敏感信息
        res.status(500).json({ error: '服务器内部错误' });
    }
});

// 验证JWT令牌并返回用户信息（用于管理员控制台登录验证）
app.get('/api/auth/verify', authenticateToken, async (req, res) => {
    try {
        // 从数据库获取完整的用户信息
        const user = await User.findOne({ where: { id: req.user.id } });
        
        if (!user) {
            return res.status(404).json({ success: false, error: '用户不存在' });
        }
        
        // 返回用户信息，包括角色
        res.json({
            success: true,
            data: {
                user: {
                    id: user.id,
                    username: user.username,
                    role: user.role,
                    score: user.score || 0,
                    solvedProblems: user.solved_problems || [],
                    registeredAt: user.registered_at || user.registeredAt
                }
            }
        });
    } catch (error) {
        console.error('验证JWT令牌错误:', error);
        res.status(500).json({ success: false, error: '服务器内部错误' });
    }
});

// 获取当前用户信息
app.get('/api/user', authenticateToken, async (req, res) => {
    try {
        // 从数据库获取完整的用户信息
        const user = await User.findOne({ where: { id: req.user.id } });
        
        if (!user) {
            return res.status(404).json({ error: '用户不存在' });
        }
        
        res.json({
            id: user.id,
            username: user.username,
            role: user.role,
            score: user.score || 0,
            solvedProblems: user.solved_problems || [],
            registeredAt: user.registered_at || user.registeredAt
        });
    } catch (error) {
        console.error('获取用户信息错误:', error);
        res.status(500).json({ error: '服务器内部错误' });
    }
});

// 用户登录（主登录端点）
app.post('/api/login', async (req, res) => {
    try {
        const { username, password } = req.body;
        
        if (!username || !password) {
            return res.status(400).json({ error: '用户名和密码不能为空' });
        }
        
        const users = await getUsers();
        const user = users.find(u => u.username === username);
        
        if (!user) {
            return res.status(401).json({ error: '用户名或密码错误' });
        }
        
        // 验证密码
        const isPasswordValid = await bcrypt.compare(password, user.password);
        
        if (!isPasswordValid) {
            return res.status(401).json({ error: '用户名或密码错误' });
        }
        
        // 生成JWT令牌
        const token = jwt.sign({ id: user.id, username: user.username, role: user.role }, JWT_SECRET, { expiresIn: '24h' });
        
        // 使用JWT编码学号，密钥为sqlflag
        const studentIdToken = jwt.sign({ student_id: username }, 'sqlflag', {
            expiresIn: '24h' // 24小时过期
        });
        
        // 设置cookie，包含token信息，使用不安全的设置，确保浏览器能正确保存
        res.cookie('token', token, { 
            httpOnly: false, // 允许客户端JavaScript访问，方便调试
            maxAge: 24 * 60 * 60 * 1000, // 24小时过期
            sameSite: 'lax', // 允许跨站点请求
            secure: false // 开发环境使用false，生产环境使用true
        });
        
        // 设置JWT编码的学号到cookie
        res.cookie('student_id', studentIdToken, { 
            httpOnly: false, // 允许客户端JavaScript访问，方便调试
            maxAge: 24 * 60 * 60 * 1000, // 24小时过期
            sameSite: 'lax', // 允许跨站点请求
            path: '/' // 确保所有路径都能访问到cookie
        });
        
        // 输出调试信息
        console.log(`🔑 登录成功，设置cookie: token=${token.substring(0, 20)}..., username=${username}`);
        
        res.json({
            message: '登录成功',
            token,
            user: {
                id: user.id,
                username,
                role: user.role,
                registeredAt: user.registeredAt,
                solvedProblems: user.solvedProblems,
                score: user.score
            }
        });
    } catch (error) {
        console.error('登录错误:', error);
        // 只返回通用错误信息，不暴露敏感信息
        res.status(500).json({ error: '服务器内部错误' });
    }
});

// 获取当前用户信息
app.get('/api/user', authenticateToken, async (req, res) => {
    try {
        // 直接从数据库获取用户，确保获取最新数据
        const user = await User.findOne({ where: { id: req.user.id } });
        
        if (!user) {
            return res.status(404).json({ error: '用户不存在' });
        }
        
        // 将Sequelize模型转换为普通对象
        const userData = user.toJSON ? user.toJSON() : user;
        
        res.json({
            id: userData.id,
            username: userData.username,
            role: userData.role,
            registeredAt: userData.registered_at || userData.registeredAt,
            solvedProblems: userData.solved_problems || [],
            score: userData.score
        });
    } catch (error) {
        console.error('获取用户信息错误:', error);
        // 只返回通用错误信息，不暴露敏感信息
        res.status(500).json({ error: '服务器内部错误' });
    }
});

// 重置用户进度
app.post('/api/users/:userId/reset-progress', authenticateToken, async (req, res) => {
    try {
        const { userId } = req.params;
        
        // 检查用户是否存在
        const user = await User.findOne({ where: { id: userId } });
        if (!user) {
            return res.status(404).json({ error: '用户不存在' });
        }
        
        // 检查是否是当前用户或管理员
        if (userId !== req.user.id) {
            // 只有管理员可以重置其他用户的进度
            const currentUser = await User.findOne({ where: { id: req.user.id } });
            if (!currentUser || currentUser.role !== 'admin') {
                return res.status(403).json({ error: '没有权限重置其他用户的进度' });
            }
        }
        
        // 直接使用 User.update 更新数据库中的用户进度，确保能正确保存
        await User.update(
            {
                solved_problems: [],
                score: 0
            },
            {
                where: { id: userId }
            }
        );
        
        // 重新获取更新后的用户数据，确保返回给客户端的是最新的数据
        const updatedUser = await User.findOne({ where: { id: userId } });
        
        // 发送排行榜更新，确保所有客户端都能看到最新的排行榜数据
        sendLeaderboardUpdate();
        
        res.json({
            message: '进度重置成功',
            user: {
                id: updatedUser.id,
                username: updatedUser.username,
                role: updatedUser.role,
                registeredAt: updatedUser.registered_at || updatedUser.registeredAt,
                solvedProblems: [],
                score: 0
            }
        });
    } catch (error) {
        console.error('重置用户进度错误:', error);
        res.status(500).json({ error: '服务器内部错误' });
    }
});

// 获取所有题目
app.get('/api/problems', async (req, res) => {
    try {
        const problems = await getProblems();
        res.json(problems);
    } catch (error) {
        console.error('获取题目错误:', error);
        // 只返回通用错误信息，不暴露敏感信息
        res.status(500).json({ error: '服务器内部错误' });
    }
});

// 添加题目（教师功能）
app.post('/api/problems', authenticateToken, requireTeacher, upload.single('phpFile'), async (req, res) => {
    try {
        const { title, description, difficulty, score, answer, input, output, sample } = req.body;
        
        // 增强的输入验证
        if (!title || typeof title !== 'string' || title.trim() === '') {
            return res.status(400).json({ error: '题目标题不能为空且必须是字符串' });
        }
        
        if (!description || typeof description !== 'string' || description.trim() === '') {
            return res.status(400).json({ error: '题目描述不能为空且必须是字符串' });
        }
        
        const validDifficulties = ['easy', 'medium', 'hard', 'expert'];
        if (!difficulty || !validDifficulties.includes(difficulty.toLowerCase())) {
            return res.status(400).json({ error: `难度必须是以下之一: ${validDifficulties.join(', ')}` });
        }
        
        const parsedScore = parseInt(score);
        if (isNaN(parsedScore) || parsedScore <= 0) {
            return res.status(400).json({ error: '分数必须是正整数' });
        }
        
        if (!answer || typeof answer !== 'string' || answer.trim() === '') {
            return res.status(400).json({ error: '答案不能为空且必须是字符串' });
        }
        
        const problems = await getProblems();
        
        // 检查是否有上传的PHP文件
        let phpFileInfo = null;
        if (req.file) {
            phpFileInfo = {
                originalName: req.file.originalname,
                filename: req.file.filename,
                path: req.file.path,
                size: req.file.size
            };
        }
        
        const newProblem = {
            id: Date.now().toString(),
            title,
            description,
            difficulty,
            score: parseInt(score),
            answer,
            input,
            output,
            sample,
            phpFile: phpFileInfo, // 存储PHP文件信息
            createdAt: new Date().toISOString()
        };
        
        problems.push(newProblem);
        await saveProblems(problems);
        
        res.status(201).json({
            message: '题目添加成功',
            problem: newProblem
        });
    } catch (error) {
        console.error('添加题目错误:', error);
        // 只返回通用错误信息，不暴露敏感信息
        res.status(500).json({ error: '服务器内部错误' });
    }
});

// 更新题目（教师功能）
app.put('/api/problems/:id', authenticateToken, requireTeacher, async (req, res) => {
    try {
        const { id } = req.params;
        const { title, description, difficulty, score, answer, input, output, sample } = req.body;
        
        // 增强的输入验证
        if (!title || typeof title !== 'string' || title.trim() === '') {
            return res.status(400).json({ error: '题目标题不能为空且必须是字符串' });
        }
        
        if (!description || typeof description !== 'string' || description.trim() === '') {
            return res.status(400).json({ error: '题目描述不能为空且必须是字符串' });
        }
        
        const validDifficulties = ['easy', 'medium', 'hard', 'expert'];
        if (!difficulty || !validDifficulties.includes(difficulty.toLowerCase())) {
            return res.status(400).json({ error: `难度必须是以下之一: ${validDifficulties.join(', ')}` });
        }
        
        const parsedScore = parseInt(score);
        if (isNaN(parsedScore) || parsedScore <= 0) {
            return res.status(400).json({ error: '分数必须是正整数' });
        }
        
        if (!answer || typeof answer !== 'string' || answer.trim() === '') {
            return res.status(400).json({ error: '答案不能为空且必须是字符串' });
        }
        
        const problems = await getProblems();
        const problemIndex = problems.findIndex(p => p.id === id);
        
        if (problemIndex === -1) {
            return res.status(404).json({ error: '题目不存在' });
        }
        
        problems[problemIndex] = {
            ...problems[problemIndex],
            title,
            description,
            difficulty,
            score: parseInt(score),
            answer,
            input,
            output,
            sample,
            updatedAt: new Date().toISOString()
        };
        
        await saveProblems(problems);
        
        res.json({
            message: '题目更新成功',
            problem: problems[problemIndex]
        });
    } catch (error) {
        console.error('更新题目错误:', error);
        // 只返回通用错误信息，不暴露敏感信息
        res.status(500).json({ error: '服务器内部错误' });
    }
});

// 删除题目（教师功能）
app.delete('/api/problems/:id', authenticateToken, requireTeacher, async (req, res) => {
    try {
        const { id } = req.params;
        
        const problems = await getProblems();
        const problemIndex = problems.findIndex(p => p.id === id);
        
        if (problemIndex === -1) {
            return res.status(404).json({ error: '题目不存在' });
        }
        
        // 如果有相关的PHP文件，删除文件
        const problem = problems[problemIndex];
        if (problem.phpFile) {
            const filePath = path.join(__dirname, problem.phpFile.path);
            if (fs.existsSync(filePath)) {
                fs.unlinkSync(filePath);
            }
        }
        
        // 删除题目
        problems.splice(problemIndex, 1);
        await saveProblems(problems);
        
        res.json({ message: '题目删除成功' });
    } catch (error) {
        console.error('删除题目错误:', error);
        // 只返回通用错误信息，不暴露敏感信息
        res.status(500).json({ error: '服务器内部错误' });
    }
});

// 获取题目详情
app.get('/api/problems/:id', async (req, res) => {
    try {
        const { id } = req.params;
        const problems = await getProblems();
        const problem = problems.find(p => p.id === id);
        
        if (!problem) {
            return res.status(404).json({ error: '题目不存在' });
        }
        
        res.json(problem);
    } catch (error) {
        console.error('获取题目详情错误:', error);
        // 只返回通用错误信息，不暴露敏感信息
        res.status(500).json({ error: '服务器内部错误' });
    }
});

// 提交题目
app.post('/api/submissions', authenticateToken, async (req, res) => {
    try {
        const { problemId, answer } = req.body;
        
        // 增强的输入验证
        if (!problemId || typeof problemId !== 'string' || problemId.trim() === '') {
            return res.status(400).json({ error: '题目ID不能为空且必须是字符串' });
        }
        
        if (typeof answer !== 'string') {
            return res.status(400).json({ error: '答案必须是字符串' });
        }
        
        const trimmedAnswer = answer.trim();
        if (trimmedAnswer === '') {
            return res.status(400).json({ error: '答案不能为空' });
        }
        
        // 从数据库获取题目
        const problem = await Problem.findOne({ where: { id: problemId } });
        
        if (!problem) {
            return res.status(404).json({ error: '题目不存在' });
        }
        
        // 获取当前登录用户
        let user = await User.findOne({ where: { id: req.user.id } });
        
        // 如果用户不存在（不应该发生，因为有认证中间件），返回错误
        if (!user) {
            return res.status(404).json({ error: '用户不存在' });
        }
        
        // 检查答案是否正确
        let isCorrect = false;
        
        // 特殊处理web-001题目，使用固定答案判断
        if (problemId === 'web-001') {
            // web-001使用固定答案，宽松匹配，允许单引号和注释符之间有空格
            const normalizedUserAnswer = answer.trim().replace(/\s+/g, ' ');
            const normalizedCorrectAnswer = problem.answer.trim().replace(/\s+/g, ' ');
            
            // 移除单引号和注释符之间的空格，使匹配更宽松
            const relaxedUserAnswer = normalizedUserAnswer.replace(/'\s*--/g, '--');
            const relaxedCorrectAnswer = normalizedCorrectAnswer.replace(/'\s*--/g, '--');
            
            // 同时支持严格匹配和宽松匹配
            isCorrect = normalizedUserAnswer === normalizedCorrectAnswer || relaxedUserAnswer === relaxedCorrectAnswer;
            console.log(`📝 web-001题目，使用宽松匹配：用户提交=${answer}, 标准化后=${normalizedUserAnswer}, 宽松处理后=${relaxedUserAnswer}, 正确答案=${problem.answer}, 标准化后=${normalizedCorrectAnswer}, 宽松处理后=${relaxedCorrectAnswer}, 结果=${isCorrect}`);
        } else if (problem.title.includes('SQL注入') || problemId.startsWith('sql-') || problem.description.includes('SQL')) {
            // 判断是否为靶场题（problemId以'sql-'或'sql_injection_'开头）
            const isTargetProblem = problemId.startsWith('sql-') || problemId.startsWith('sql_injection_');
            
            // 解析靶场ID，假设problemId的格式为'sql_injection_1'或类似格式，提取数字部分
            const targetIdMatch = problemId.match(/\d+/);
            const targetId = targetIdMatch ? targetIdMatch[0] : 0;
            
            // 1. 标准化用户提交的答案（只去除多余空格，保持原始大小写）
            const normalizedUserAnswer = answer.trim().replace(/\s+/g, ' ');
            
            // 2. 检查动态flag
            let dynamicFlagMatch = false;
            let currentDynamicFlag = null;
            if (isTargetProblem) {
                // 从数据库获取当前靶场的动态flag
                const dynamicFlag = await getTargetFlag(targetId);
                currentDynamicFlag = dynamicFlag;
                
                if (dynamicFlag) {
                    // 验证用户提交的答案是否与动态flag匹配，使用更宽松的比较方式
                    const normalizedDynamicFlag = dynamicFlag.trim().replace(/\s+/g, ' ');
                    dynamicFlagMatch = normalizedUserAnswer === normalizedDynamicFlag;
                    console.log(`🎯 动态flag验证：时间=${new Date().toISOString()}, 靶场ID=${targetId}, 用户提交=${answer}, 标准化后=${normalizedUserAnswer}, 正确flag=${dynamicFlag}, 标准化后=${normalizedDynamicFlag}, 结果=${dynamicFlagMatch}`);
                }
            }
            
            // 3. 检查固定答案
            let fixedAnswerMatch = false;
            if (problem.answer) {
                // 验证用户提交的答案是否与固定答案匹配，使用更宽松的比较方式
                const normalizedFixedAnswer = problem.answer.trim().replace(/\s+/g, ' ');
                fixedAnswerMatch = normalizedUserAnswer === normalizedFixedAnswer;
                console.log(`📝 固定答案验证：时间=${new Date().toISOString()}, 题目ID=${problemId}, 用户提交=${answer}, 标准化后=${normalizedUserAnswer}, 正确答案=${problem.answer}, 标准化后=${normalizedFixedAnswer}, 结果=${fixedAnswerMatch}`);
            }
            
            // 4. 根据题目类型使用不同的验证策略
            if (isTargetProblem) {
                // 靶场题：只使用动态flag验证，不支持固定答案验证
                isCorrect = dynamicFlagMatch;
                console.log(`🎯 靶场题验证结果：动态flag匹配=${dynamicFlagMatch}, 最终结果=${isCorrect}`);
            } else {
                // 普通SQL注入题：使用固定答案验证
                isCorrect = fixedAnswerMatch;
                console.log(`📝 普通SQL注入题验证结果：固定答案匹配=${fixedAnswerMatch}, 最终结果=${isCorrect}`);
            }
            
            // 4. 如果答案正确，生成新的动态flag，使当前flag失效
            if (isCorrect && isTargetProblem) {
                // 记录替换前的flag信息
                const replaceTime = new Date().toISOString();
                console.log(`📝 开始替换动态flag：时间=${replaceTime}, 靶场ID=${targetId}, 当前flag=${currentDynamicFlag}`);
                
                // 生成新的动态flag，替换当前的flag
                // 获取用户IP作为标识符
                const userIP = req.ip || '127.0.0.1';
                
                // 生成新的动态flag
                console.log(`🔄 生成新动态flag：时间=${replaceTime}, 靶场ID=${targetId}, 用户IP=${userIP}`);
                const newDynamicFlag = generateDynamicFlag(targetId, userIP);
                
                // 更新数据库中的flag值
                try {
                    // 构建对应的题目ID，假设题目ID格式为'sql_injection_1'或类似格式
                    const targetConfigPath = path.join(__dirname, 'data', 'flag_config.json');
                    if (fs.existsSync(targetConfigPath)) {
                        const flagConfig = JSON.parse(fs.readFileSync(targetConfigPath, 'utf8'));
                        // 将targetId转换为数字，确保能够正确获取配置
                        const numericTargetId = parseInt(targetId);
                        const targetConfig = flagConfig[numericTargetId];
                        if (targetConfig) {
                            const { tableName, fieldName } = targetConfig;
                            console.log(`📊 数据库配置：时间=${replaceTime}, 靶场ID=${targetId}, 表名=${tableName}, 字段名=${fieldName}`);
                            
                            // 使用MySQL连接池执行更新操作
                            const pool = mysql.createPool({
                                ...mysqlConfig,
                                connectionLimit: 5,
                                waitForConnections: true,
                                queueLimit: 0
                            });
                            
                            // 执行更新操作
                            const updateResult = await pool.execute(`UPDATE ${tableName} SET ${fieldName} = ? WHERE id = 1`, [newDynamicFlag]);
                            await pool.end();
                            
                            // 记录更新结果
                            console.log(`✅ 动态flag更新成功：时间=${replaceTime}, 靶场ID=${targetId}, 影响行数=${updateResult[0].affectedRows}, 旧flag=${currentDynamicFlag}, 新flag=${newDynamicFlag}`);
                            console.log(`📌 替换完成：时间=${replaceTime}, 靶场ID=${targetId}, 新flag=${newDynamicFlag}已生效，旧flag=${currentDynamicFlag}已失效`);
                        } else {
                            console.error(`❌ 未找到靶场配置：时间=${replaceTime}, 靶场ID=${targetId}, numericTargetId=${numericTargetId}`);
                        }
                    }
                } catch (err) {
                    console.error(`❌ 更新动态flag错误：时间=${replaceTime}, 靶场ID=${targetId}, 错误信息=${err.message}`);
                }
            }
            
            // 4. 记录详细的验证信息，只保留动态flag相关的日志
            console.log(`✅ 答案验证详情：时间=${new Date().toISOString()}, 靶场ID=${targetId}, 用户提交=${answer}, 标准化后=${normalizedUserAnswer}, 动态flag匹配=${dynamicFlagMatch}, 最终结果=${isCorrect}`);
        } else {
            // 其他类型题目，使用精确匹配
            isCorrect = answer === problem.answer;
            console.log(`📝 其他类型题目，精确匹配：用户提交=${answer}, 正确答案=${problem.answer}, 结果=${isCorrect}`);
        }
        
        // 创建提交记录
        const submission = await Submission.create({
            id: Date.now().toString(),
            problem_id: problemId,
            user_id: user.id,
            username: user.username,
            answer: answer.trim(),
            is_correct: isCorrect,
            submitted_at: new Date()
        });
        
        // 记录答案提交操作
        addOperationRecord(req.ip, problemId, '答案提交', `答案: ${answer.trim()}, 是否正确: ${isCorrect}`, !isCorrect, user.username);
        
        // 更新用户得分，只处理来自限时考试的提交
        const isTimedExam = req.body.examType === 'timed';
        
        if (isCorrect && isTimedExam) {
            // 检查用户是否已经解决过该题目
            const solvedProblems = user.solved_problems || [];
            if (!solvedProblems.includes(problemId)) {
                // 更新用户已解决的题目和得分
                const updatedProblems = [...solvedProblems, problemId];
                const updatedScore = user.score + problem.score;
                
                await User.update({
                    solved_problems: updatedProblems,
                    score: updatedScore
                }, {
                    where: { id: user.id }
                });
                
                // 更新用户对象
                user.solved_problems = updatedProblems;
                user.score = updatedScore;
                
                // 如果是学生用户且解决了SQL注入题目，重新生成所有靶场的flag值
                if (user.role === 'student' && (problem.title.includes('SQL注入') || problem.category === 'web' || problem.description.includes('SQL'))) {
                    console.log(`🎯 学生${user.username}提交正确的SQL注入答案，开始重新生成所有靶场的flag值...`);
                    await regenerateAllFlags();
                }
            }
        }
        
        // 只有限时考试的提交才发送排行榜更新
        if (isTimedExam) {
            sendLeaderboardUpdate();
        }
        
        res.json({
            message: isCorrect ? '回答正确！' : '回答错误，请继续努力！',
            isCorrect,
            score: user.score,
            solvedProblems: user.solved_problems
        });
    } catch (error) {
        console.error('提交题目错误:', error);
        // 只返回通用错误信息，不暴露敏感信息
        res.status(500).json({ error: '服务器内部错误' });
    }
});

// 获取用户提交记录
app.get('/api/submissions/user/:userId', authenticateToken, async (req, res) => {
    try {
        const { userId } = req.params;
        
        // 只有管理员/教师可以查看其他用户的提交记录
        if (req.user.id !== userId) {
            const users = await getUsers();
            const user = users.find(u => u.id === req.user.id);
            if (user.role !== 'admin' && user.role !== 'teacher') {
                return res.status(403).json({ error: '没有权限查看其他用户的提交记录' });
            }
        }
        
        const submissions = await Submission.findAll({ where: { user_id: userId } });
        // 将数据库模型转换为普通对象，并格式化字段名
        const userSubmissions = submissions.map(submission => {
            const sub = submission.toJSON ? submission.toJSON() : submission;
            return {
                id: sub.id,
                problemId: sub.problem_id,
                userId: sub.user_id,
                username: sub.username,
                answer: sub.answer,
                isCorrect: sub.is_correct,
                submittedAt: sub.submitted_at
            };
        });
        
        res.json(userSubmissions);
    } catch (error) {
        console.error('获取用户提交记录错误:', error);
        // 只返回通用错误信息，不暴露敏感信息
        res.status(500).json({ error: '服务器内部错误' });
    }
});

// 获取所有提交记录（教师功能）
app.get('/api/submissions', authenticateToken, requireTeacher, async (req, res) => {
    try {
        const submissions = await getSubmissions();
        // 将数据库模型转换为普通对象，并格式化字段名
        const formattedSubmissions = submissions.map(submission => {
            const sub = submission.toJSON ? submission.toJSON() : submission;
            return {
                id: sub.id,
                problemId: sub.problem_id,
                userId: sub.user_id,
                username: sub.username,
                answer: sub.answer,
                isCorrect: sub.is_correct,
                submittedAt: sub.submitted_at
            };
        });
        res.json(formattedSubmissions);
    } catch (error) {
        console.error('获取所有提交记录错误:', error);
        // 只返回通用错误信息，不暴露敏感信息
        res.status(500).json({ error: '服务器内部错误' });
    }
});

// 获取题目提交记录（教师功能）
app.get('/api/submissions/problem/:problemId', authenticateToken, requireTeacher, async (req, res) => {
    try {
        const { problemId } = req.params;
        const submissions = await Submission.findAll({ where: { problem_id: problemId } });
        // 将数据库模型转换为普通对象，并格式化字段名
        const problemSubmissions = submissions.map(submission => {
            const sub = submission.toJSON ? submission.toJSON() : submission;
            return {
                id: sub.id,
                problemId: sub.problem_id,
                userId: sub.user_id,
                username: sub.username,
                answer: sub.answer,
                isCorrect: sub.is_correct,
                submittedAt: sub.submitted_at
            };
        });
        res.json(problemSubmissions);
    } catch (error) {
        console.error('获取题目提交记录错误:', error);
        // 只返回通用错误信息，不暴露敏感信息
        res.status(500).json({ error: '服务器内部错误' });
    }
});

// 获取当前考试信息
app.get('/api/contest/current', async (req, res) => {
    try {
        const currentContest = await getCurrentContest();
        res.json(currentContest);
    } catch (error) {
        console.error('获取当前考试信息错误:', error);
        // 只返回通用错误信息，不暴露敏感信息
        res.status(500).json({ error: '服务器内部错误' });
    }
});

// 兼容前端请求的路由
app.get('/api/contest', async (req, res) => {
    try {
        const currentContest = await getCurrentContest();
        res.json(currentContest);
    } catch (error) {
        console.error('获取当前考试信息错误:', error);
        // 只返回通用错误信息，不暴露敏感信息
        res.status(500).json({ error: '服务器内部错误' });
    }
});

// 更新考试配置（教师功能）
app.put('/api/contest/:id', authenticateToken, requireTeacher, async (req, res) => {
    try {
        const { id } = req.params;
        const { title, startTime, endTime, duration } = req.body;
        
        if (!title || !startTime || !endTime || !duration) {
            return res.status(400).json({ error: '考试信息不完整' });
        }
        
        const contests = await getContests();
        const contestIndex = contests.findIndex(c => c.id === id);
        
        if (contestIndex === -1) {
            return res.status(404).json({ error: '考试不存在' });
        }
        
        contests[contestIndex] = {
            ...contests[contestIndex],
            title,
            startTime,
            endTime,
            duration,
            updatedAt: new Date().toISOString()
        };
        
        await saveContests(contests);
        
        res.json({
            message: '考试配置更新成功',
            contest: contests[contestIndex]
        });
    } catch (error) {
        console.error('更新考试配置错误:', error);
        // 只返回通用错误信息，不暴露敏感信息
        res.status(500).json({ error: '服务器内部错误' });
    }
});

// 获取排行榜
app.get(['/api/scoreboard', '/api/leaderboard'], async (req, res) => {
    try {
        console.log('📡 收到 /api/scoreboard 或 /api/leaderboard 请求');
        const users = await getUsers();
        console.log('👥 从数据库获取到用户:', users);
        
        // 获取当前考试状态
        const currentContest = await getCurrentContest();
        
        // 转换用户数据，确保属性正确
        const processedUsers = users.map(user => {
            // 将 Sequelize 模型转换为普通对象
            const userObj = user.toJSON ? user.toJSON() : user;
            return {
                id: userObj.id,
                username: userObj.username,
                score: userObj.score,
                solvedProblems: userObj.solved_problems || [], // 使用正确的字段名并提供默认值
                registeredAt: userObj.registered_at || userObj.registeredAt
            };
        });
        
        // 按得分排序，得分相同按解题数量排序，解题数量相同按注册时间排序
        const sortedUsers = [...processedUsers]
            .sort((a, b) => {
                if (b.score !== a.score) {
                    return b.score - a.score;
                }
                // 确保 solvedProblems 始终是数组
                const bSolvedCount = Array.isArray(b.solvedProblems) ? b.solvedProblems.length : 0;
                const aSolvedCount = Array.isArray(a.solvedProblems) ? a.solvedProblems.length : 0;
                if (bSolvedCount !== aSolvedCount) {
                    return bSolvedCount - aSolvedCount;
                }
                return new Date(a.registeredAt) - new Date(b.registeredAt);
            })
            .map(user => ({
                id: user.id,
                username: user.username,
                score: user.score,
                solvedProblems: user.solvedProblems, // 保留完整的solvedProblems数组
                solvedCount: Array.isArray(user.solvedProblems) ? user.solvedProblems.length : 0,
                penalty: 0, // 添加penalty字段，默认为0
                registeredAt: user.registeredAt
            }));
        
        console.log('🏆 生成的排行榜数据:', sortedUsers);
        
        // 返回排行榜数据和考试状态
        res.json({
            contest: currentContest,
            leaderboard: sortedUsers
        });
    } catch (error) {
        console.error('获取排行榜错误:', error);
        // 只返回通用错误信息，不暴露敏感信息
        res.status(500).json({ error: '服务器内部错误' });
    }
});

// 获取当前考试状态
app.get('/api/contest/status', async (req, res) => {
    try {
        const currentContest = await getCurrentContest();
        res.json({
            contest: currentContest,
            status: currentContest ? currentContest.status : 'no_contest'
        });
    } catch (error) {
        console.error('获取考试状态错误:', error);
        res.status(500).json({ error: '服务器内部错误' });
    }
});

// 获取管理员统计数据
app.get('/api/admin/statistics', authenticateToken, requireAdmin, async (req, res) => {
    try {
        const users = await getUsers();
        const problems = await getProblems();
        const submissions = await getSubmissions();
        
        // 统计已解决问题数量
        const solvedProblemsSet = new Set();
        users.forEach(user => {
            const solvedProblems = user.solved_problems || [];
            solvedProblems.forEach(problemId => {
                solvedProblemsSet.add(problemId);
            });
        });
        
        res.json({
            success: true,
            data: {
                totalUsers: users.length,
                totalProblems: problems.length,
                totalSubmissions: submissions.length,
                solvedProblems: solvedProblemsSet.size
            }
        });
    } catch (error) {
        logger.error('获取管理员统计数据错误', {
            url: req.originalUrl,
            method: req.method,
            error: error.message
        });
        res.status(500).json({ success: false, error: '服务器内部错误' });
    }
});

// ***********************************************
// ** 公告功能API端点 **
// ** 功能: 提供公告相关的HTTP API接口 **
// ***********************************************

// 获取公告列表（公开API，不需要认证）
app.get('/api/announcements', async (req, res) => {
    try {
        const announcements = await getAnnouncements();
        res.json({
            success: true,
            data: announcements
        });
    } catch (error) {
        logger.error('获取公告列表失败', {
            url: req.originalUrl,
            method: req.method,
            error: error.message
        });
        res.status(500).json({ success: false, error: '获取公告列表失败' });
    }
});

// 添加公告（需要管理员认证）
app.post('/api/announcements', authenticateToken, async (req, res) => {
    try {
        // 检查用户是否为管理员
        const user = await User.findOne({ where: { id: req.user.id } });
        if (!user || user.role !== 'admin') {
            return res.status(403).json({ success: false, error: '权限不足，只有管理员可以添加公告' });
        }
        
        const { title, content, author } = req.body;
        
        if (!title || !content) {
            return res.status(400).json({ success: false, error: '标题和内容不能为空' });
        }
        
        const newAnnouncement = await addAnnouncement(title, content, author || user.username);
        res.status(201).json({
            success: true,
            data: newAnnouncement,
            message: '公告添加成功'
        });
    } catch (error) {
        logger.error('添加公告失败', {
            url: req.originalUrl,
            method: req.method,
            error: error.message
        });
        res.status(500).json({ success: false, error: error.message || '添加公告失败' });
    }
});

// 删除公告（需要管理员认证）
app.delete('/api/announcements/:id', authenticateToken, async (req, res) => {
    try {
        // 检查用户是否为管理员
        const user = await User.findOne({ where: { id: req.user.id } });
        if (!user || user.role !== 'admin') {
            return res.status(403).json({ success: false, error: '权限不足，只有管理员可以删除公告' });
        }
        
        const { id } = req.params;
        await deleteAnnouncement(id);
        res.json({
            success: true,
            message: '公告删除成功'
        });
    } catch (error) {
        logger.error('删除公告失败', {
            url: req.originalUrl,
            method: req.method,
            error: error.message
        });
        res.status(500).json({ success: false, error: error.message || '删除公告失败' });
    }
});

// 更新公告（需要管理员认证）
app.put('/api/announcements/:id', authenticateToken, async (req, res) => {
    try {
        // 检查用户是否为管理员
        const user = await User.findOne({ where: { id: req.user.id } });
        if (!user || user.role !== 'admin') {
            return res.status(403).json({ success: false, error: '权限不足，只有管理员可以更新公告' });
        }
        
        const { id } = req.params;
        const { title, content } = req.body;
        
        if (!title || !content) {
            return res.status(400).json({ success: false, error: '标题和内容不能为空' });
        }
        
        const updatedAnnouncement = await updateAnnouncement(id, title, content);
        res.json({
            success: true,
            data: updatedAnnouncement,
            message: '公告更新成功'
        });
    } catch (error) {
        logger.error('更新公告失败', {
            url: req.originalUrl,
            method: req.method,
            error: error.message
        });
        res.status(500).json({ success: false, error: error.message || '更新公告失败' });
    }
});

// 获取所有用户列表（管理员功能）- 旧端点，保持兼容
app.get('/api/users', authenticateToken, requireAdmin, async (req, res) => {
    try {
        const users = await getUsers();
        
        // 转换用户数据，确保属性正确
        const processedUsers = users.map(user => {
            // 将 Sequelize 模型转换为普通对象
            const userObj = user.toJSON ? user.toJSON() : user;
            return {
                id: userObj.id,
                username: userObj.username,
                role: userObj.role,
                score: userObj.score,
                solvedProblems: userObj.solved_problems || [],
                registeredAt: userObj.registered_at || userObj.registeredAt
            };
        });
        
        res.json(processedUsers);
    } catch (error) {
        logger.error('获取用户列表错误', {
            url: req.originalUrl,
            method: req.method,
            error: error.message
        });
        res.status(500).json({ error: '服务器内部错误' });
    }
});

// 获取所有用户列表（管理员功能）- 新端点，用于管理员面板
app.get('/api/admin/users', authenticateToken, requireAdmin, async (req, res) => {
    try {
        const users = await getUsers();
        
        // 转换用户数据，确保属性正确
        const processedUsers = users.map(user => {
            // 将 Sequelize 模型转换为普通对象
            const userObj = user.toJSON ? user.toJSON() : user;
            return {
                id: userObj.id,
                username: userObj.username,
                role: userObj.role,
                score: userObj.score,
                solvedProblems: userObj.solved_problems || [],
                createdAt: userObj.createdAt || userObj.registered_at || userObj.registeredAt
            };
        });
        
        res.json({
            success: true,
            data: {
                users: processedUsers
            }
        });
    } catch (error) {
        logger.error('获取管理员用户列表错误', {
            url: req.originalUrl,
            method: req.method,
            error: error.message
        });
        res.status(500).json({ success: false, error: '服务器内部错误' });
    }
});

// 创建用户（管理员功能）
app.post('/api/admin/users', authenticateToken, requireAdmin, async (req, res) => {
    try {
        const { username, password, role } = req.body;
        
        // 验证输入
        if (!username || !password || !role) {
            return res.status(400).json({ success: false, error: '用户名、密码和角色不能为空' });
        }
        
        const validRoles = ['admin', 'teacher', 'student'];
        if (!validRoles.includes(role)) {
            return res.status(400).json({ success: false, error: `角色必须是以下之一: ${validRoles.join(', ')}` });
        }
        
        // 检查用户名是否已存在
        const users = await getUsers();
        if (users.find(u => u.username === username)) {
            return res.status(400).json({ success: false, error: '用户名已存在' });
        }
        
        // 密码加密
        const hashedPassword = await bcrypt.hash(password, 10);
        
        // 创建用户
        const newUser = {
            id: Date.now().toString(),
            username,
            password: hashedPassword,
            role,
            solved_problems: [],
            score: 0,
            registered_at: new Date(),
            createdAt: new Date()
        };
        
        await User.create(newUser);
        
        res.json({
            success: true,
            message: '用户创建成功',
            data: {
                user: {
                    id: newUser.id,
                    username: newUser.username,
                    role: newUser.role
                }
            }
        });
    } catch (error) {
        logger.error('创建用户错误', {
            url: req.originalUrl,
            method: req.method,
            error: error.message
        });
        res.status(500).json({ success: false, error: '服务器内部错误' });
    }
});

// 修改用户角色（管理员功能）
app.put('/api/admin/users/:userId/role', authenticateToken, requireAdmin, async (req, res) => {
    try {
        const { userId } = req.params;
        const { role } = req.body;
        
        // 验证输入
        const validRoles = ['admin', 'teacher', 'student'];
        if (!role || !validRoles.includes(role)) {
            return res.status(400).json({ success: false, error: `角色必须是以下之一: ${validRoles.join(', ')}` });
        }
        
        // 不能将自己的角色修改为非管理员
        if (userId === req.user.id && role !== 'admin') {
            return res.status(400).json({ success: false, error: '不能将自己的角色修改为非管理员' });
        }
        
        // 更新用户角色
        await User.update({ role }, { where: { id: userId } });
        
        res.json({
            success: true,
            message: '角色修改成功'
        });
    } catch (error) {
        logger.error('修改用户角色错误', {
            url: req.originalUrl,
            method: req.method,
            error: error.message
        });
        res.status(500).json({ success: false, error: '服务器内部错误' });
    }
});

// 删除用户（管理员功能）
app.delete('/api/admin/users/:userId', authenticateToken, requireAdmin, async (req, res) => {
    try {
        const { userId } = req.params;
        
        // 不能删除自己
        if (userId === req.user.id) {
            return res.status(400).json({ success: false, error: '不能删除自己' });
        }
        
        // 删除用户
        await User.destroy({ where: { id: userId } });
        
        res.json({
            success: true,
            message: '用户删除成功'
        });
    } catch (error) {
        logger.error('删除用户错误', {
            url: req.originalUrl,
            method: req.method,
            error: error.message
        });
        res.status(500).json({ success: false, error: '服务器内部错误' });
    }
});

// 获取管理员提交记录
app.get('/api/admin/submissions', authenticateToken, requireAdmin, async (req, res) => {
    try {
        const submissions = await Submission.findAll();
        
        // 转换提交数据，确保属性正确
        const processedSubmissions = submissions.map(submission => {
            // 将 Sequelize 模型转换为普通对象
            const subObj = submission.toJSON ? submission.toJSON() : submission;
            return {
                id: subObj.id,
                userId: subObj.user_id,
                problemId: subObj.problem_id,
                username: subObj.username,
                answer: subObj.answer,
                isCorrect: subObj.is_correct,
                submittedAt: subObj.submitted_at
            };
        });
        
        res.json({
            success: true,
            data: {
                submissions: processedSubmissions
            }
        });
    } catch (error) {
        logger.error('获取管理员提交记录错误', {
            url: req.originalUrl,
            method: req.method,
            error: error.message
        });
        res.status(500).json({ success: false, error: '服务器内部错误' });
    }
});

// 获取实时监控数据
app.get('/api/admin/monitoring', authenticateToken, requireAdmin, async (req, res) => {
    try {
        // 使用真实的用户活动数据，而不是模拟数据
        const activeUsers = activeIPs.size;
        const totalOperations = operationHistory.length;
        const alertCount = operationHistory.filter(log => log.isAnomaly).length;
        
        // 统计SQL注入尝试次数
        const sqlInjections = operationHistory.filter(log => 
            log.action === 'SQL注入尝试' || 
            log.details.includes('SQL注入') || 
            log.details.includes('sql injection')
        ).length;
        
        // 获取最近的活跃用户
        const recentUsers = new Map();
        operationHistory.slice(0, 50).forEach(log => {
            if (log.username && !recentUsers.has(log.username)) {
                recentUsers.set(log.username, {
                    username: log.username,
                    ip: log.ip,
                    currentTarget: log.targetId,
                    activity: log.action
                });
            }
        });
        const users = Array.from(recentUsers.values());
        
        // 获取最近的系统日志
        const logs = operationHistory.slice(0, 50).map(log => ({
            timestamp: log.timestamp,
            level: log.isAnomaly ? 'warning' : 'info',
            message: log.action,
            username: log.username,
            details: log.details
        }));
        
        // 获取最近的异常警告
        const alerts = operationHistory.filter(log => log.isAnomaly).slice(0, 20).map(log => ({
            timestamp: log.timestamp,
            level: 'warning',
            message: log.action,
            details: log.details
        }));
        
        // 获取最近的跨靶场检测记录
        const crossTarget = operationHistory.filter(log => 
            log.action === '跨靶场flag使用' || 
            log.details.includes('跨靶场')
        ).slice(0, 20).map(log => ({
            timestamp: log.timestamp,
            username: log.username,
            ip: log.ip,
            sourceTarget: log.sourceTarget || log.targetId,
            targetTarget: log.targetTarget || log.targetId,
            status: log.details
        }));
        
        const monitoringData = {
            activeUsers,
            totalOperations,
            alertCount,
            sqlInjections,
            users,
            logs,
            alerts,
            crossTarget
        };
        
        res.json({
            success: true,
            data: monitoringData
        });
    } catch (error) {
        logger.error('获取实时监控数据错误', {
            url: req.originalUrl,
            method: req.method,
            error: error.message
        });
        res.status(500).json({ success: false, error: '服务器内部错误' });
    }
});

// 获取系统日志，支持过滤
app.get('/api/admin/logs', authenticateToken, requireAdmin, async (req, res) => {
    try {
        const { level } = req.query;
        
        // 这里实现系统日志的获取逻辑
        // 目前返回模拟数据，实际应用中应从数据库或日志文件获取
        const logs = [
            {
                timestamp: new Date().toISOString(),
                level: 'info',
                message: '服务器启动',
                details: '服务器成功启动，监听端口 3003'
            },
            {
                timestamp: new Date().toISOString(),
                level: 'info',
                message: '用户登录',
                details: '用户 admin 成功登录'
            },
            {
                timestamp: new Date().toISOString(),
                level: 'warning',
                message: '无效的SQL注入',
                details: '用户 user1 尝试了无效的SQL注入'
            },
            {
                timestamp: new Date().toISOString(),
                level: 'error',
                message: '数据库连接失败',
                details: '无法连接到MySQL数据库'
            }
        ];
        
        // 根据level过滤日志
        const filteredLogs = level && level !== 'all' 
            ? logs.filter(log => log.level === level)
            : logs;
        
        res.json({
            success: true,
            data: {
                logs: filteredLogs
            }
        });
    } catch (error) {
        logger.error('获取系统日志错误', {
            url: req.originalUrl,
            method: req.method,
            error: error.message
        });
        res.status(500).json({ success: false, error: '服务器内部错误' });
    }
});

// 获取用户排名
app.get('/api/ranking/:userId', authenticateToken, async (req, res) => {
    try {
        const { userId } = req.params;
        const users = await getUsers();
        
        // 获取当前考试状态
        const currentContest = await getCurrentContest();
        
        // 按得分排序
        const sortedUsers = [...users]
            .sort((a, b) => {
                if (b.score !== a.score) {
                    return b.score - a.score;
                }
                if (b.solvedProblems.length !== a.solvedProblems.length) {
                    return b.solvedProblems.length - a.solvedProblems.length;
                }
                return new Date(a.registeredAt) - new Date(b.registeredAt);
            });
        
        // 查找用户排名
        const userIndex = sortedUsers.findIndex(user => user.id === userId);
        
        if (userIndex === -1) {
            return res.status(404).json({ error: '用户不存在' });
        }
        
        const user = sortedUsers[userIndex];
        
        res.json({
            contest: currentContest,
            userId,
            username: user.username,
            rank: userIndex + 1,
            score: user.score,
            solvedProblems: user.solvedProblems.length,
            totalUsers: sortedUsers.length
        });
    } catch (error) {
        console.error('获取用户排名错误:', error);
        // 只返回通用错误信息，不暴露敏感信息
        res.status(500).json({ error: '服务器内部错误' });
    }
});

// 保存文件上传（用于PHP文件上传靶场）
app.post('/api/upload', (req, res) => {
    try {
        upload.single('file')(req, res, (err) => {
            if (err) {
                return res.status(400).json({ error: err.message });
            }
            
            if (!req.file) {
                return res.status(400).json({ error: '没有文件上传' });
            }
            
            res.json({
                message: '文件上传成功',
                file: {
                    originalName: req.file.originalname,
                    filename: req.file.filename,
                    path: req.file.path,
                    size: req.file.size
                }
            });
        });
    } catch (error) {
        console.error('文件上传错误:', error);
        // 只返回通用错误信息，不暴露敏感信息
        res.status(500).json({ error: '服务器内部错误' });
    }
});

// 全局WebSocket相关变量
let wss = null; // WebSocket服务器实例
const clients = new Set(); // 保存所有连接的客户端
let lastOperationHistoryLength = 0; // 记录上次操作历史的长度，用于判断是否需要更新

// 发送排行榜更新到所有客户端
async function sendLeaderboardUpdate() {
    try {
        // 获取最新用户数据
        const users = await getUsers();
        
        // 转换用户数据，确保属性正确
        const processedUsers = users.map(user => {
            // 将 Sequelize 模型转换为普通对象
            const userObj = user.toJSON ? user.toJSON() : user;
            return {
                id: userObj.id,
                username: userObj.username,
                score: userObj.score,
                solvedProblems: userObj.solved_problems || [],
                registeredAt: userObj.registered_at || userObj.registeredAt
            };
        });
        
        // 按得分排序，得分相同按解题数量排序，解题数量相同按注册时间排序
        const sortedUsers = [...processedUsers]
            .sort((a, b) => {
                if (b.score !== a.score) {
                    return b.score - a.score;
                }
                // 确保 solvedProblems 始终是数组
                const bSolvedCount = Array.isArray(b.solvedProblems) ? b.solvedProblems.length : 0;
                const aSolvedCount = Array.isArray(a.solvedProblems) ? a.solvedProblems.length : 0;
                if (bSolvedCount !== aSolvedCount) {
                    return bSolvedCount - aSolvedCount;
                }
                return new Date(a.registeredAt) - new Date(b.registeredAt);
            });
        
        // 准备消息，添加更详细的用户状态信息
        const message = JSON.stringify({
            type: 'update',
            data: {
                leaderboard: sortedUsers,
                timestamp: new Date().toISOString(),
                // 添加每个用户的详细解题状态，方便前端更新
                usersStatus: users.reduce((statusMap, user) => {
                    statusMap[user.id] = {
                        solvedProblems: user.solved_problems || [],
                        score: user.score,
                        solvedCount: Array.isArray(user.solved_problems) ? user.solved_problems.length : 0
                    };
                    return statusMap;
                }, {})
            }
        });
        
        // 发送给所有连接的客户端
        let sentCount = 0;
        for (const client of clients) {
            if (client.readyState === WebSocket.OPEN) {
                client.send(message);
                sentCount++;
            }
        }
        
        logger.info('已发送排行榜更新', { 
            totalUsers: sortedUsers.length, 
            sentToClients: sentCount, 
            totalClients: clients.size 
        });
    } catch (error) {
        logger.error('发送排行榜更新错误', { 
            error: error.message,
            stack: error.stack
        });
    }
}

// 初始化服务器
async function initServer() {
    // 初始化数据库
    await initializeDatabase();
    
    // 更新数据库中的考试配置
    try {
        console.log('🔄 正在更新数据库中的考试配置...');
        const startTime = new Date('2025-12-18T19:30:00+08:00'); // 12月18日19:30开始
        const endTime = new Date(startTime.getTime() + 60 * 60 * 1000); // 持续60分钟
        
        // 使用Contest模型直接更新数据库
        await Contest.upsert({
            id: 'contest-001',
            title: 'SQL注入实战考试',
            start_time: startTime,
            end_time: endTime,
            duration: 60,
            status: 'upcoming'
        });
        
        console.log('✅ 数据库中的考试配置已更新');
    } catch (error) {
        console.error('❌ 更新数据库考试配置错误:', error);
    }
    
    // 创建HTTP服务器
    const server = http.createServer(app);
    
    // 创建WebSocket服务器
    wss = new WebSocket.Server({ server });
    
    // 处理WebSocket连接
        wss.on('connection', (ws) => {
            clients.add(ws);
            logger.info('WebSocket客户端已连接', { 
                connectionCount: clients.size 
            });
            
            // 发送初始排行榜数据
            sendLeaderboardUpdate();
            
            // 处理客户端断开连接
            ws.on('close', () => {
                clients.delete(ws);
                logger.info('WebSocket客户端已断开', { 
                    connectionCount: clients.size 
                });
            });
            
            // 处理错误
            ws.on('error', (error) => {
                logger.error('WebSocket错误', { 
                    error: error.message,
                    stack: error.stack
                });
            });
        });
    
    // 启动服务器，监听所有网络接口，支持局域网访问
    server.listen(PORT, '0.0.0.0', () => {
        logger.info('网络安全攻防竞赛系统后端服务已启动', {
            port: PORT,
            apiUrl: 'http://localhost:' + PORT + '/api',
            frontendUrl: 'http://localhost:' + PORT + '/login_system.html',
            scoreboardUrl: 'http://localhost:' + PORT + '/acm_scoreboard.html',
            timedExamUrl: 'http://localhost:' + PORT + '/problem_solve_timed.html'
        });
        logger.info('WebSocket服务已启动，支持实时排行榜更新');
        logger.info('服务器已配置为支持局域网访问');
    });
}

// 监考页面路由
app.get('/admin/monitoring', (req, res) => {
    // 简单的IP限制，只允许本地访问
    const clientIP = req.ip || '127.0.0.1';
    if (clientIP !== '127.0.0.1' && clientIP !== '::1') {
        res.status(403).send('禁止访问：仅允许本地访问监考页面');
        return;
    }
    
    let html = `
        <!DOCTYPE html>
        <html lang="zh-CN">
        <head>
            <meta charset="UTF-8">
            <meta name="viewport" content="width=device-width, initial-scale=1.0">
            <title>SQL注入靶场 - 监考页面</title>
            <style>
                /* 全局样式重置和基础设置 */
                * {
                    margin: 0;
                    padding: 0;
                    box-sizing: border-box;
                }
                
                /* 黑色背景 */
                body {
                    font-family: 'Courier New', Courier, monospace;
                    background: #000000;
                    color: #00ff00;
                    line-height: 1.6;
                    min-height: 100vh;
                    padding: 20px;
                }
                
                /* 标题样式 */
                h1 {
                    color: #00ff00;
                    margin-bottom: 20px;
                    font-size: 1.8rem;
                    font-weight: bold;
                }
                
                h2 {
                    color: #00ffff;
                    margin: 20px 0 10px;
                    font-size: 1.4rem;
                }
                
                /* 信息文本样式 */
                .info-text {
                    margin: 10px 0;
                    font-size: 16px;
                    color: #00ff00;
                }
                
                /* 操作日志样式 */
                .log-container {
                    margin: 20px 0;
                    padding: 15px;
                    border: 1px solid #00ff00;
                    max-height: 400px;
                    overflow-y: auto;
                }
                
                .log-entry {
                    margin: 10px 0;
                    padding: 10px;
                    border-bottom: 1px dashed #00ff00;
                    font-size: 14px;
                }
                
                .log-entry.anomaly {
                    background-color: rgba(255, 0, 0, 0.1);
                    border-left: 3px solid #ff0000;
                    color: #ff0000;
                }
                
                .log-entry .timestamp {
                    color: #ffff00;
                    font-weight: bold;
                }
                
                .log-entry .ip {
                    color: #00ffff;
                }
                
                .log-entry .target {
                    color: #ff00ff;
                }
                
                .log-entry .action {
                    color: #00ff00;
                    font-weight: bold;
                }
                
                .log-entry .details {
                    color: #ffffff;
                    margin-left: 10px;
                }
                
                /* 统计信息样式 */
                .stats {
                    display: flex;
                    gap: 20px;
                    margin: 20px 0;
                    flex-wrap: wrap;
                }
                
                .stat-card {
                    background-color: rgba(0, 255, 0, 0.1);
                    border: 1px solid #00ff00;
                    padding: 15px;
                    min-width: 200px;
                    flex: 1;
                }
                
                .stat-title {
                    font-size: 14px;
                    color: #00ffff;
                    margin-bottom: 5px;
                }
                
                .stat-value {
                    font-size: 24px;
                    font-weight: bold;
                    color: #00ff00;
                }
                
                /* 过滤器样式 */
                .filters {
                    margin: 20px 0;
                }
                
                select, input[type="text"] {
                    background: #000000;
                    color: #00ff00;
                    border: 1px solid #00ff00;
                    padding: 8px;
                    margin-right: 10px;
                    font-family: 'Courier New', Courier, monospace;
                }
                
                /* 控制按钮样式 */
                button {
                    background: #00ff00;
                    color: #000000;
                    border: 1px solid #00ff00;
                    padding: 10px 20px;
                    font-size: 16px;
                    border-radius: 0;
                    cursor: pointer;
                    font-family: 'Courier New', Courier, monospace;
                    font-weight: bold;
                    margin-right: 10px;
                    margin-top: 10px;
                }
                
                button:hover {
                    background: #000000;
                    color: #00ff00;
                    border: 1px solid #00ff00;
                }
            </style>
        </head>
        <body>
            <div class="container">
                <h1>SQL注入靶场 - 监考页面</h1>
                
                <!-- 统计信息 -->
                <div class="stats">
                    <div class="stat-card">
                        <div class="stat-title">总操作次数</div>
                        <div class="stat-value" id="totalOperations">0</div>
                    </div>
                    <div class="stat-card">
                        <div class="stat-title">异常行为次数</div>
                        <div class="stat-value" id="anomalyCount">0</div>
                    </div>
                    <div class="stat-card">
                        <div class="stat-title">当前在线IP数</div>
                        <div class="stat-value" id="onlineIPs">0</div>
                    </div>
                    <div class="stat-card">
                        <div class="stat-title">活跃靶场数</div>
                        <div class="stat-value" id="activeTargets">0</div>
                    </div>
                </div>
                
                <!-- 过滤器 -->
                <div class="filters">
                    <label for="targetFilter">靶场过滤：</label>
                    <select id="targetFilter">
                        <option value="all">所有靶场</option>
                        <option value="1">靶场1</option>
                        <option value="2">靶场2</option>
                        <option value="3">靶场3</option>
                        <option value="4">靶场4</option>
                        <option value="5">靶场5</option>
                    </select>
                    
                    <label for="actionFilter">操作类型：</label>
                    <select id="actionFilter">
                        <option value="all">所有操作</option>
                        <option value="访问靶场">访问靶场</option>
                        <option value="SQL注入">SQL注入</option>
                        <option value="跨靶场访问">跨靶场访问</option>
                        <option value="获取flag">获取flag</option>
                        <option value="查询错误">查询错误</option>
                    </select>
                    
                    <label for="showAnomalies">只显示异常：</label>
                    <input type="checkbox" id="showAnomalies">
                    
                    <button onclick="refreshLogs()">刷新日志</button>
                    <button onclick="clearLogs()">清空日志</button>
                </div>
                
                <!-- 操作日志 -->
                <h2>实时操作日志</h2>
                <div class="log-container" id="operationLog"></div>
                
                <!-- 异常行为日志 -->
                <h2>异常行为记录</h2>
                <div class="log-container" id="anomalyLog"></div>
            </div>
            
            <script>
                // 实时更新日志
                function updateLogs() {
                    fetch('/admin/logs')
                        .then(response => response.json())
                        .then(data => {
                            // 更新统计信息
                            document.getElementById('totalOperations').textContent = data.totalOperations;
                            document.getElementById('anomalyCount').textContent = data.anomalyCount;
                            document.getElementById('onlineIPs').textContent = data.onlineIPs;
                            document.getElementById('activeTargets').textContent = data.activeTargets;
                            
                            // 更新操作日志
                            const operationLog = document.getElementById('operationLog');
                            operationLog.innerHTML = '';
                            data.operationLogs.forEach(log => {
                                const logEntry = createLogEntry(log);
                                operationLog.appendChild(logEntry);
                            });
                            
                            // 更新异常日志
                            const anomalyLog = document.getElementById('anomalyLog');
                            anomalyLog.innerHTML = '';
                            data.anomalyLogs.forEach(log => {
                                const logEntry = createLogEntry(log);
                                anomalyLog.appendChild(logEntry);
                            });
                        })
                        .catch(error => console.error('获取日志失败:', error));
                }
                
                // 创建日志条目
                function createLogEntry(log) {
                    const div = document.createElement('div');
                    div.className = 'log-entry ' + (log.isAnomaly ? 'anomaly' : '');
                    
                    div.innerHTML = '<span class="timestamp">' + log.timestamp + '</span> ' +
                        '<span class="ip">IP: ' + log.ip + '</span> ' +
                        '<span class="target">靶场: ' + log.targetId + '</span> ' +
                        '<span class="action">' + log.action + '</span> ' +
                        '<span class="details">' + log.details + '</span>';
                    
                    return div;
                }
                
                // 刷新日志
                function refreshLogs() {
                    updateLogs();
                }
                
                // 清空日志
                function clearLogs() {
                    fetch('/admin/logs/clear', { method: 'POST' })
                        .then(() => {
                            updateLogs();
                        })
                        .catch(error => console.error('清空日志失败:', error));
                }
                
                // 初始加载
                updateLogs();
                
                // 定时更新（每2秒，减少刷新频率）
                setInterval(updateLogs, 2000);
            </script>
        </body>
        </html>
    `;
    
    res.send(html);
});

// 获取日志数据的API
app.get('/admin/logs', authenticateToken, requireAdmin, (req, res) => {
    // 统计信息
    const totalOperations = operationHistory.length;
    const anomalyCount = operationHistory.filter(log => log.isAnomaly).length;
    const onlineIPs = activeIPs.size; // 使用活跃IP集合，准确反映当前在线人数
    const activeTargets = new Set(operationHistory.slice(0, 50).map(log => log.targetId)).size; // 只统计最近50条记录中的活跃靶场
    
    // 分离正常日志和异常日志
    const operationLogs = operationHistory.filter(log => !log.isAnomaly).slice(0, 50); // 只显示最近50条
    const anomalyLogs = operationHistory.filter(log => log.isAnomaly).slice(0, 50); // 只显示最近50条
    
    res.json({
        totalOperations,
        anomalyCount,
        onlineIPs,
        activeTargets,
        operationLogs,
        anomalyLogs
    });
});

// 清空日志的API
app.post('/admin/logs/clear', authenticateToken, requireAdmin, (req, res) => {
    
    // 清空操作历史
    operationHistory.length = 0;
    
    // 清空日志文件
    fs.writeFileSync(OPERATION_LOG_FILE, '');
    fs.writeFileSync(ANOMALY_LOG_FILE, '');
    
    res.json({ success: true, message: '日志已清空' });
});

// 统一错误处理中间件
app.use((err, req, res, next) => {
    // 记录详细错误信息到控制台
    logger.error('服务器错误', {
        url: req.originalUrl,
        method: req.method,
        ip: req.ip,
        error: err.message,
        stack: err.stack
    });
    
    // 向客户端返回通用错误信息，不暴露敏感信息
    res.status(500).json({
        error: '服务器内部错误，请稍后重试',
        requestId: Date.now().toString(36) + Math.random().toString(36).substr(2)
    });
});

// 404 处理中间件
app.use((req, res) => {
    res.status(404).json({
        error: '请求的资源不存在',
        url: req.originalUrl
    });
});

// 启动服务器
initServer();
