const express = require('express');
const fs = require('fs');
const path = require('path');
const cors = require('cors');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const multer = require('multer');
const app = express();
const PORT = process.env.PORT || 3004; // 使用不同端口避免冲突
const JWT_SECRET = 'acm_competition_secret_key';

// 中间件
app.use(cors());
app.use(express.json());
app.use(express.static('.'));

// 配置multer用于文件上传
const storage = multer.diskStorage({
    destination: function (req, file, cb) {
        cb(null, 'uploads/');
    },
    filename: function (req, file, cb) {
        // 保存原始文件名，但添加时间戳前缀以避免冲突
        const timestamp = Date.now();
        cb(null, timestamp + '_' + file.originalname);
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

// 数据存储文件路径
const USERS_FILE = path.join(__dirname, 'data', 'users.json');
const PROBLEMS_FILE = path.join(__dirname, 'data', 'problems.json');
const SUBMISSIONS_FILE = path.join(__dirname, 'data', 'submissions.json');
const CONTESTS_FILE = path.join(__dirname, 'data', 'contests.json');

// 确保数据目录存在
const dataDir = path.join(__dirname, 'data');
if (!fs.existsSync(dataDir)) {
    fs.mkdirSync(dataDir);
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
    const contestConfig = {
        "id": "contest-001",
        "title": "SQL注入实战考试",
        "startTime": "2025-12-19T19:30:00+08:00", // 考试开始时间
        "endTime": "2025-12-19T20:30:00+08:00",   // 考试结束时间
        "duration": 60, // 考试时长（分钟）
        "status": "upcoming" // upcoming, ongoing, ended
    };
    fs.writeFileSync(CONTESTS_FILE, JSON.stringify([contestConfig]));
}

// 读取用户数据
function getUsers() {
    try {
        return JSON.parse(fs.readFileSync(USERS_FILE, 'utf8'));
    } catch (error) {
        return [];
    }
}

// 保存用户数据
function saveUsers(users) {
    fs.writeFileSync(USERS_FILE, JSON.stringify(users, null, 2));
}

// 读取题目数据
function getProblems() {
    try {
        const data = JSON.parse(fs.readFileSync(PROBLEMS_FILE, 'utf8'));
        // 检查数据是否被包装在problems对象中
        return data.problems || data;
    } catch (error) {
        return [];
    }
}

// 保存题目数据
function saveProblems(problems) {
    fs.writeFileSync(PROBLEMS_FILE, JSON.stringify(problems, null, 2));
}

// 读取提交记录
function getSubmissions() {
    try {
        return JSON.parse(fs.readFileSync(SUBMISSIONS_FILE, 'utf8'));
    } catch (error) {
        return [];
    }
}

// 保存提交记录
function saveSubmissions(submissions) {
    fs.writeFileSync(SUBMISSIONS_FILE, JSON.stringify(submissions, null, 2));
}

// 读取考试配置
function getContests() {
    try {
        return JSON.parse(fs.readFileSync(CONTESTS_FILE, 'utf8'));
    } catch (error) {
        return [];
    }
}

// 保存考试配置
function saveContests(contests) {
    fs.writeFileSync(CONTESTS_FILE, JSON.stringify(contests, null, 2));
}

// 获取当前考试状态
function getCurrentContest() {
    const contests = getContests();
    if (contests.length === 0) return null;
    
    const contest = contests[0];
    const now = new Date();
    const startTime = new Date(contest.startTime);
    const endTime = new Date(contest.endTime);
    
    // 更新考试状态
    if (now < startTime) {
        contest.status = 'upcoming';
    } else if (now >= startTime && now <= endTime) {
        contest.status = 'ongoing';
    } else {
        contest.status = 'ended';
    }
    
    // 计算剩余时间
    if (contest.status === 'upcoming') {
        contest.timeRemaining = Math.ceil((startTime - now) / 1000); // 秒
    } else if (contest.status === 'ongoing') {
        contest.timeRemaining = Math.ceil((endTime - now) / 1000); // 秒
    } else {
        contest.timeRemaining = 0;
    }
    
    return contest;
}

// JWT认证中间件
function authenticateToken(req, res, next) {
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.split(' ')[1];
    
    if (token == null) return res.sendStatus(401);
    
    jwt.verify(token, JWT_SECRET, (err, user) => {
        if (err) return res.sendStatus(403);
        req.user = user;
        next();
    });
}

// 教师权限验证中间件
function requireTeacher(req, res, next) {
    if (req.user.role !== 'admin' && req.user.role !== 'teacher') {
        return res.status(403).json({ error: '需要教师权限' });
    }
    next();
}

// 注册接口
app.post('/api/register', async (req, res) => {
    try {
        const { username, password, role } = req.body;
        
        if (!username || !password) {
            return res.status(400).json({ error: '用户名和密码不能为空' });
        }
        
        const users = getUsers();
        if (users.some(user => user.username === username)) {
            return res.status(400).json({ error: '用户名已存在' });
        }
        
        const hashedPassword = await bcrypt.hash(password, 10);
        const newUser = {
            id: `user_${Date.now()}`,
            username,
            password: hashedPassword,
            role: role || 'student',
            solvedProblems: [],
            createdAt: new Date().toISOString()
        };
        
        users.push(newUser);
        saveUsers(users);
        
        const token = jwt.sign({ id: newUser.id, username: newUser.username, role: newUser.role }, JWT_SECRET, { expiresIn: '7d' });
        
        res.json({ token, user: { id: newUser.id, username: newUser.username, role: newUser.role, solvedProblems: newUser.solvedProblems } });
    } catch (error) {
        console.error('注册错误:', error);
        res.status(500).json({ error: '服务器内部错误' });
    }
});

// 登录接口
app.post('/api/login', async (req, res) => {
    try {
        const { username, password } = req.body;
        
        const users = getUsers();
        const user = users.find(user => user.username === username);
        
        if (!user || !(await bcrypt.compare(password, user.password))) {
            return res.status(401).json({ error: '用户名或密码错误' });
        }
        
        const token = jwt.sign({ id: user.id, username: user.username, role: user.role }, JWT_SECRET, { expiresIn: '7d' });
        
        res.json({ token, user: { id: user.id, username: user.username, role: user.role, solvedProblems: user.solvedProblems } });
    } catch (error) {
        console.error('登录错误:', error);
        res.status(500).json({ error: '服务器内部错误' });
    }
});

// 获取用户信息接口
app.get('/api/user', authenticateToken, (req, res) => {
    const users = getUsers();
    const user = users.find(u => u.id === req.user.id);
    
    if (user) {
        res.json({ id: user.id, username: user.username, role: user.role, solvedProblems: user.solvedProblems });
    } else {
        res.status(404).json({ error: '用户不存在' });
    }
});

// 获取题目列表接口
app.get('/api/problems', (req, res) => {
    try {
        const problems = getProblems();
        res.json(problems);
    } catch (error) {
        console.error('获取题目错误:', error);
        res.status(500).json({ error: '服务器内部错误' });
    }
});

// 获取排行榜接口
app.get('/api/leaderboard', (req, res) => {
    try {
        const users = getUsers();
        const submissions = getSubmissions();
        
        // 计算每个用户的得分
        const userScores = users.map(user => {
            const userSubmissions = submissions.filter(sub => sub.userId === user.id && sub.isCorrect);
            const solvedProblems = [...new Set(userSubmissions.map(sub => sub.problemId))];
            
            return {
                userId: user.id,
                username: user.username,
                solvedCount: solvedProblems.length,
                submissions: userSubmissions.length,
                solvedProblems: solvedProblems,
                createdAt: user.createdAt
            };
        });
        
        // 按解决题目数量排序
        userScores.sort((a, b) => {
            if (b.solvedCount !== a.solvedCount) {
                return b.solvedCount - a.solvedCount;
            }
            // 解决题目数量相同时，按提交时间排序
            return new Date(a.createdAt) - new Date(b.createdAt);
        });
        
        res.json(userScores);
    } catch (error) {
        console.error('获取排行榜错误:', error);
        res.status(500).json({ error: '服务器内部错误' });
    }
});

// 获取提交记录接口
app.get('/api/submissions/:userId', authenticateToken, (req, res) => {
    try {
        const userId = req.params.userId;
        const submissions = getSubmissions();
        const userSubmissions = submissions.filter(sub => sub.userId === userId);
        
        res.json(userSubmissions);
    } catch (error) {
        console.error('获取提交记录错误:', error);
        res.status(500).json({ error: '服务器内部错误' });
    }
});

// 获取所有提交记录接口（教师功能）
app.get('/api/submissions', authenticateToken, requireTeacher, (req, res) => {
    try {
        const submissions = getSubmissions();
        res.json(submissions);
    } catch (error) {
        console.error('获取所有提交记录错误:', error);
        res.status(500).json({ error: '服务器内部错误' });
    }
});

// 获取滚榜数据接口
app.get('/api/rollboard', (req, res) => {
    try {
        const users = getUsers();
        const submissions = getSubmissions();
        
        // 计算每个用户的得分
        const userScores = users.map(user => {
            const userSubmissions = submissions.filter(sub => sub.userId === user.id && sub.isCorrect);
            const solvedProblems = [...new Set(userSubmissions.map(sub => sub.problemId))];
            
            return {
                userId: user.id,
                username: user.username,
                solvedCount: solvedProblems.length,
                solvedProblems: solvedProblems
            };
        });
        
        // 按解决题目数量排序
        userScores.sort((a, b) => {
            if (b.solvedCount !== a.solvedCount) {
                return b.solvedCount - a.solvedCount;
            }
            return 0;
        });
        
        res.json(userScores);
    } catch (error) {
        console.error('获取滚榜数据错误:', error);
        res.status(500).json({ error: '服务器内部错误' });
    }
});

// 获取PHP文件内容接口（教师功能）
app.get('/api/php-file/:filename', authenticateToken, requireTeacher, (req, res) => {
    try {
        const filename = req.params.filename;
        const filePath = path.join(__dirname, 'uploads', filename);
        
        if (fs.existsSync(filePath)) {
            const content = fs.readFileSync(filePath, 'utf8');
            res.json({ filename, content });
        } else {
            res.status(404).json({ error: '文件不存在' });
        }
    } catch (error) {
        console.error('获取PHP文件内容错误:', error);
        res.status(500).json({ error: '服务器内部错误' });
    }
});

// 添加题目接口（教师功能）
app.post('/api/problems', authenticateToken, requireTeacher, upload.single('phpFile'), (req, res) => {
    try {
        const { title, description, difficulty, score, answer, input, output, sample } = req.body;
        
        if (!title || !description || !difficulty || !score || !answer) {
            return res.status(400).json({ error: '题目信息不完整' });
        }
        
        const problems = getProblems();
        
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
        
        // 创建新题目
        const newProblem = {
            id: `prob_${Date.now()}`,
            title,
            description,
            difficulty,
            category: 'web',
            score: parseInt(score),
            answer,
            input,
            output,
            sample,
            phpFile: phpFileInfo,
            createdAt: new Date().toISOString(),
            updatedAt: new Date().toISOString()
        };
        
        problems.push(newProblem);
        saveProblems(problems);
        
        res.status(201).json(newProblem);
    } catch (error) {
        console.error('添加题目错误:', error);
        res.status(500).json({ error: '服务器内部错误' });
    }
});

// 提交答案接口（带考试时间限制）
app.post('/api/submissions', authenticateToken, async (req, res) => {
    try {
        const { problemId, answer } = req.body;
        
        if (!problemId || !answer) {
            return res.status(400).json({ error: '题目ID和答案不能为空' });
        }
        
        // 检查考试状态
        const contest = getCurrentContest();
        if (contest && contest.status !== 'ongoing') {
            return res.status(403).json({ 
                error: contest.status === 'upcoming' ? '考试尚未开始' : '考试已结束',
                contestStatus: contest.status
            });
        }
        
        const problems = getProblems();
        const problem = problems.find(p => p.id === problemId);
        
        if (!problem) {
            return res.status(404).json({ error: '题目不存在' });
        }
        
        const users = getUsers();
        const userIndex = users.findIndex(u => u.id === req.user.id);
        
        if (userIndex === -1) {
            return res.status(404).json({ error: '用户不存在' });
        }
        
        // 检查是否已经解决过此题
        if (!users[userIndex].solvedProblems) {
            users[userIndex].solvedProblems = [];
        }
        if (users[userIndex].solvedProblems.includes(problemId)) {
            return res.status(400).json({ error: '您已经解决过此题' });
        }
        
        // 检查答案是否正确
        let isCorrect = false;
        
        // 处理SQL注入题目的特殊情况
        if (problem.title.toLowerCase().includes('sql注入') || problem.category === 'sql_injection') {
            // 这里可以添加动态flag验证逻辑
            // 目前使用静态答案比较
            isCorrect = answer.trim().toUpperCase() === problem.answer.trim().toUpperCase();
        } else {
            // 普通题目答案验证
            isCorrect = answer.trim().toLowerCase() === problem.answer.toLowerCase();
        }
        
        // 创建提交记录
        const submission = {
            id: `sub_${Date.now()}`,
            userId: req.user.id,
            problemId,
            answer: answer.trim(),
            isCorrect,
            submittedAt: new Date().toISOString()
        };
        
        // 保存提交记录
        const submissions = getSubmissions();
        submissions.push(submission);
        saveSubmissions(submissions);
        
        // 如果答案正确，更新用户的已解决题目列表
        if (isCorrect) {
            users[userIndex].solvedProblems.push(problemId);
            saveUsers(users);
        }
        
        res.json({
            isCorrect,
            submission,
            contestStatus: contest ? contest.status : 'none'
        });
    } catch (error) {
        console.error('提交答案错误:', error);
        res.status(500).json({ error: '服务器内部错误' });
    }
});

// 重置用户进度接口
app.post('/api/users/:userId/reset-progress', authenticateToken, (req, res) => {
    try {
        const users = getUsers();
        const userIndex = users.findIndex(u => u.id === req.params.userId);
        
        if (userIndex === -1) {
            return res.status(404).json({ error: '用户不存在' });
        }
        
        // 重置用户的已解决题目列表
        users[userIndex].solvedProblems = [];
        saveUsers(users);
        
        // 删除该用户的所有提交记录
        const submissions = getSubmissions();
        const filteredSubmissions = submissions.filter(sub => sub.userId !== req.params.userId);
        saveSubmissions(filteredSubmissions);
        
        res.json({ success: true, message: '用户进度已重置' });
    } catch (error) {
        console.error('重置用户进度错误:', error);
        res.status(500).json({ error: '服务器内部错误' });
    }
});

// 获取考试配置接口
app.get('/api/contest', (req, res) => {
    try {
        const contest = getCurrentContest();
        res.json(contest);
    } catch (error) {
        console.error('获取考试配置错误:', error);
        res.status(500).json({ error: '服务器内部错误' });
    }
});

// 健康检查接口
app.get('/api/health', (req, res) => {
    res.json({ status: 'ok', timestamp: new Date().toISOString() });
});

// 执行MySQL查询的函数
async function executeMysqlQuery(query) {
    // 防止shell注入的安全措施
    // 1. 检查并限制危险的SQL命令
    const dangerousCommands = ['LOAD_FILE', 'INTO OUTFILE', 'INTO DUMPFILE', 'EXECUTE', 'PREPARE', 'DEALLOCATE', 'HANDLER', 'CONNECT', 'SET GLOBAL', 'SET SESSION', 'CREATE USER', 'GRANT', 'REVOKE', 'ALTER USER', 'DROP USER', 'SHUTDOWN', 'KILL', 'RESTART', 'RELOAD', 'FLUSH'];
    const lowerQuery = query.toLowerCase();
    
    for (const cmd of dangerousCommands) {
        if (lowerQuery.includes(cmd.toLowerCase())) {
            console.warn('检测到危险SQL命令:', cmd);
            return [];
        }
    }
    
    // 2. 限制UNION查询的表名，只允许查询flag_1到flag_6表
    if (lowerQuery.includes('union')) {
        // 只允许查询flag_1到flag_6表
        const flagTableRegex = /flag_[1-6]/i;
        if (!flagTableRegex.test(query)) {
            console.warn('UNION查询只允许查询flag_1到flag_6表');
            return [];
        }
    }
    
    // 3. 限制堆叠查询，防止执行多个SQL语句
    if (query.includes(';')) {
        console.warn('检测到堆叠查询，已阻止');
        return [];
    }
    
    // 4. 限制时间延迟函数，防止时间盲注过度消耗资源
    const timeFunctions = ['SLEEP', 'BENCHMARK', 'DELAYED', 'WAITFOR'];
    for (const func of timeFunctions) {
        if (lowerQuery.includes(func.toLowerCase())) {
            console.warn('检测到时间延迟函数:', func);
            return [];
        }
    }
    
    // 5. 限制编码转换函数，防止编码绕过
    const encodingFunctions = ['CONVERT', 'CAST', 'UNHEX', 'HEX', 'ASCII', 'CHAR'];
    for (const func of encodingFunctions) {
        if (lowerQuery.includes(func)) {
            console.warn('检测到编码转换函数:', func);
            // 允许编码函数，但记录日志
            // 不阻止，因为编码转换是正常SQL注入的一部分
        }
    }
    
    // 这里是模拟实现，实际应该连接到MySQL数据库
    console.log('执行MySQL查询:', query);
    
    // 模拟返回结果
    return [
        { id: 1, username: 'admin', password: 'admin123' }
    ];
}

// 获取靶场flag的函数
async function getTargetFlag(targetId) {
    // 这里是模拟实现，实际应该从MySQL数据库中读取
    console.log('获取靶场flag:', targetId);
    return `FLAG{SQL_INJECTION_${targetId}_FLAG}`;
}

// SQL注入靶场CSS样式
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

// 靶场1：简单字符串注入
app.get('/sql_injection/target1', async (req, res) => {
    const id = req.query.id;
    let html = `
        <!DOCTYPE html>
        <html lang="zh-CN">
        <head>
            <meta charset="UTF-8">
            <meta name="viewport" content="width=device-width, initial-scale=1.0">
            <title>SQL注入靶场1：简单字符串注入</title>
            ${sqlInjectionCSS}
        </head>
        <body>
            <div class="container">
                <h1>SQL注入靶场1：简单字符串注入</h1>
                <div class="target-info">
                    <span class="difficulty easy">简单</span>
                    <p>目标：从MySQL数据库中获取flag</p>
                    <p>描述：这是一个基础的字符串拼接注入靶场，适合初学者学习SQL注入的基本概念。</p>
                </div>
                <p>请输入用户名查询用户信息：</p>
    `;
    
    if (id) {
        const query = `SELECT * FROM users_1 WHERE username = '${id}'`;
        html += `<div class="sql-statement">Your sql statement is ${query}</div>`;
        
        let results = [];
        
        try {
            // 执行MySQL查询
            results = await executeMysqlQuery(query);
            
            // 显示查询结果
            if (results.length > 0) {
                html += `<h3>查询结果：</h3>`;
                html += `<div class="query-results">`;
                results.forEach(row => {
                    html += `<div class="result-row">`;
                    for (const [key, value] of Object.entries(row)) {
                        html += `<div class="result-field"><strong>${key}:</strong> ${value}</div>`;
                    }
                    html += `</div>`;
                });
                html += `</div>`;
            }
            
            // 检查注入
            if (id.toLowerCase().includes('union') || id.toLowerCase().includes('select')) {
                // 从MySQL数据库中读取flag
                const flagResults = await executeMysqlQuery('SELECT flag_value FROM flag_1 LIMIT 1');
                if (flagResults.length > 0) {
                    html += `<h3 class="success">🎉 成功！找到Flag：${flagResults[0].flag_value}</h3>`;
                }
            }
        } catch (err) {
            console.error('数据库查询错误：', err);
            html += `<p class="error">数据库查询错误：${err.message}</p>`;
        }
    }
    
    html += `
        <form method='GET'>
            <input type='text' name='id' placeholder='输入用户名' value='${id || ''}' />
            <div style="margin-top: 10px;">
                <input type='submit' value='查询' />
                <input type='button' value='重置' onclick="window.location.href='http://localhost:${PORT}/sql_injection/target1'" />
            </div>
        </form>
        </div>
        </body>
        </html>
    `;
    
    res.send(html);
});

// 靶场2：数字型注入
app.get('/sql_injection/target2', async (req, res) => {
    const id = req.query.id;
    let html = `
        <!DOCTYPE html>
        <html lang="zh-CN">
        <head>
            <meta charset="UTF-8">
            <meta name="viewport" content="width=device-width, initial-scale=1.0">
            <title>SQL注入靶场2：数字型注入</title>
            ${sqlInjectionCSS}
        </head>
        <body>
            <div class="container">
                <h1>SQL注入靶场2：数字型注入</h1>
                <div class="target-info">
                    <span class="difficulty easy">简单</span>
                    <p>目标：从MySQL数据库中获取flag</p>
                    <p>描述：这是一个数字型SQL注入靶场，ID参数直接拼接到SQL查询中。</p>
                </div>
                <p>请输入ID查询用户信息：</p>
    `;
    
    if (id) {
        const query = `SELECT * FROM users_2 WHERE id = ${id}`;
        html += `<div class="sql-statement">Your sql statement is ${query}</div>`;
        
        let results = [];
        
        try {
            // 执行MySQL查询
            results = await executeMysqlQuery(query);
            
            // 显示查询结果
            if (results.length > 0) {
                html += `<h3>查询结果：</h3>`;
                html += `<div class="query-results">`;
                results.forEach(row => {
                    html += `<div class="result-row">`;
                    for (const [key, value] of Object.entries(row)) {
                        html += `<div class="result-field"><strong>${key}:</strong> ${value}</div>`;
                    }
                    html += `</div>`;
                });
                html += `</div>`;
            }
            
            // 检查注入
            if (id.toLowerCase().includes('union') || id.toLowerCase().includes('select') || id.includes(';')) {
                // 从MySQL数据库中读取flag
                const flagResults = await executeMysqlQuery('SELECT flag_value FROM flag_2 LIMIT 1');
                if (flagResults.length > 0) {
                    html += `<h3 class="success">🎉 成功！找到Flag：${flagResults[0].flag_value}</h3>`;
                }
            }
        } catch (err) {
            console.error('数据库查询错误：', err);
            html += `<p class="error">数据库查询错误：${err.message}</p>`;
        }
    }
    
    html += `
        <form method='GET'>
            <input type='text' name='id' placeholder='输入ID' value='${id || ''}' />
            <div style="margin-top: 10px;">
                <input type='submit' value='查询' />
                <input type='button' value='重置' onclick="window.location.href='http://localhost:${PORT}/sql_injection/target2'" />
            </div>
        </form>
        </div>
        </body>
        </html>
    `;
    
    res.send(html);
});

// 靶场3：报错注入
app.get('/sql_injection/target3', async (req, res) => {
    const id = req.query.id;
    let html = `
        <!DOCTYPE html>
        <html lang="zh-CN">
        <head>
            <meta charset="UTF-8">
            <meta name="viewport" content="width=device-width, initial-scale=1.0">
            <title>SQL注入靶场3：报错注入</title>
            ${sqlInjectionCSS}
        </head>
        <body>
            <div class="container">
                <h1>SQL注入靶场3：报错注入</h1>
                <div class="target-info">
                    <span class="difficulty medium">中等</span>
                    <p>目标：从MySQL数据库中获取flag</p>
                    <p>描述：这是一个报错注入靶场，通过触发数据库错误来获取信息。</p>
                </div>
                <p>请输入ID查询用户信息：</p>
    `;
    
    if (id) {
        const query = `SELECT * FROM users_3 WHERE id = ${id}`;
        html += `<div class="sql-statement">Your sql statement is ${query}</div>`;
        
        let results = [];
        
        try {
            // 执行MySQL查询
            results = await executeMysqlQuery(query);
            
            // 显示查询结果
            if (results.length > 0) {
                html += `<h3>查询结果：</h3>`;
                html += `<div class="query-results">`;
                results.forEach(row => {
                    html += `<div class="result-row">`;
                    for (const [key, value] of Object.entries(row)) {
                        html += `<div class="result-field"><strong>${key}:</strong> ${value}</div>`;
                    }
                    html += `</div>`;
                });
                html += `</div>`;
            }
            
            // 检查报错注入
            const errorInjectionPatterns = ["extractvalue", "updatexml", "floor\(rand\(\)\*2\)", "exp\(", "benchmark"];
            const hasErrorInjection = errorInjectionPatterns.some(pattern => 
                id.toLowerCase().includes(pattern)
            );
            
            if (hasErrorInjection) {
                // 从MySQL数据库中读取flag
                const flagResults = await executeMysqlQuery('SELECT flag_value FROM flag_3 LIMIT 1');
                if (flagResults.length > 0) {
                    html += `<h3 class="success">🎉 成功！找到Flag：${flagResults[0].flag_value}</h3>`;
                }
            }
        } catch (err) {
            console.error('数据库查询错误：', err);
            html += `<p class="error">数据库查询错误：${err.message}</p>`;
        }
    }
    
    html += `
        <form method='GET'>
            <input type='text' name='id' placeholder='输入ID' value='${id || ''}' />
            <div style="margin-top: 10px;">
                <input type='submit' value='查询' />
                <input type='button' value='重置' onclick="window.location.href='http://localhost:${PORT}/sql_injection/target3'" />
            </div>
        </form>
        </div>
        </body>
        </html>
    `;
    
    res.send(html);
});

// 靶场4：布尔盲注
app.get('/sql_injection/target4', async (req, res) => {
    const id = req.query.id;
    let html = `
        <!DOCTYPE html>
        <html lang="zh-CN">
        <head>
            <meta charset="UTF-8">
            <meta name="viewport" content="width=device-width, initial-scale=1.0">
            <title>SQL注入靶场4：布尔盲注</title>
            ${sqlInjectionCSS}
        </head>
        <body>
            <div class="container">
                <h1>SQL注入靶场4：布尔盲注</h1>
                <div class="target-info">
                    <span class="difficulty medium">中等</span>
                    <p>目标：从MySQL数据库中获取flag</p>
                    <p>描述：这是一个布尔盲注靶场，只能通过页面返回的布尔值判断注入结果。</p>
                </div>
                <p>请输入用户名查询用户是否存在：</p>
    `;
    
    if (id) {
        const query = `SELECT * FROM users_4 WHERE username = '${id}'`;
        html += `<div class="sql-statement">Your sql statement is ${query}</div>`;
        
        let exists = false;
        
        try {
            // 执行MySQL查询
            const results = await executeMysqlQuery(query);
            exists = results.length > 0;
            
            // 显示查询结果
            if (results.length > 0) {
                html += `<h3>查询结果：</h3>`;
                html += `<div class="query-results">`;
                results.forEach(row => {
                    html += `<div class="result-row">`;
                    for (const [key, value] of Object.entries(row)) {
                        html += `<div class="result-field"><strong>${key}:</strong> ${value}</div>`;
                    }
                    html += `</div>`;
                });
                html += `</div>`;
            }
            
            // 检查布尔盲注
            if (id.toLowerCase().includes('and') || id.toLowerCase().includes('or')) {
                // 从MySQL数据库中读取flag
                const flagResults = await executeMysqlQuery('SELECT flag_value FROM flag_4 LIMIT 1');
                if (flagResults.length > 0) {
                    html += `<h3 class="success">🎉 成功！找到Flag：${flagResults[0].flag_value}</h3>`;
                }
            }
        } catch (err) {
            console.error('数据库查询错误：', err);
            html += `<p class="error">数据库查询错误：${err.message}</p>`;
        }
    }
    
    html += `
        <form method='GET'>
            <input type='text' name='id' placeholder='输入用户名' value='${id || ''}' />
            <div style="margin-top: 10px;">
                <input type='submit' value='查询' />
                <input type='button' value='重置' onclick="window.location.href='http://localhost:${PORT}/sql_injection/target4'" />
            </div>
        </form>
        </div>
        </body>
        </html>
    `;
    
    res.send(html);
});

// 靶场5：时间盲注
app.get('/sql_injection/target5', async (req, res) => {
    const id = req.query.id;
    let html = `
        <!DOCTYPE html>
        <html lang="zh-CN">
        <head>
            <meta charset="UTF-8">
            <meta name="viewport" content="width=device-width, initial-scale=1.0">
            <title>SQL注入靶场5：时间盲注</title>
            ${sqlInjectionCSS}
        </head>
        <body>
            <div class="container">
                <h1>SQL注入靶场5：时间盲注</h1>
                <div class="target-info">
                    <span class="difficulty medium">中等</span>
                    <p>目标：从MySQL数据库中获取flag</p>
                    <p>描述：这是一个时间盲注靶场，只能通过页面响应时间判断注入结果。</p>
                </div>
                <p>请输入用户名查询用户信息：</p>
    `;
    
    if (id) {
        const query = `SELECT * FROM users_5 WHERE username = '${id}'`;
        html += `<div class="sql-statement">Your sql statement is ${query}</div>`;
        
        // 检查时间盲注
        const timeBlindPatterns = ["sleep\(", "benchmark\(", "waitfor delay ", "pg_sleep\("];
        const hasTimeBlind = timeBlindPatterns.some(pattern => 
            id.toLowerCase().includes(pattern)
        );
        
        let results = [];
        
        try {
            // 模拟时间延迟
            if (hasTimeBlind) {
                await new Promise(resolve => setTimeout(resolve, 2000));
            }
            
            // 执行MySQL查询
            results = await executeMysqlQuery(query);
            
            // 显示查询结果
            if (results.length > 0) {
                html += `<h3>查询结果：</h3>`;
                html += `<div class="query-results">`;
                results.forEach(row => {
                    html += `<div class="result-row">`;
                    for (const [key, value] of Object.entries(row)) {
                        html += `<div class="result-field"><strong>${key}:</strong> ${value}</div>`;
                    }
                    html += `</div>`;
                });
                html += `</div>`;
            }
            
            // 检查时间盲注
            if (hasTimeBlind) {
                // 从MySQL数据库中读取flag
                const flagResults = await executeMysqlQuery('SELECT flag_value FROM flag_5 LIMIT 1');
                if (flagResults.length > 0) {
                    html += `<h3 class="success">🎉 成功！找到Flag：${flagResults[0].flag_value}</h3>`;
                }
            }
        } catch (err) {
            console.error('数据库查询错误：', err);
            html += `<p class="error">数据库查询错误：${err.message}</p>`;
        }
    }
    
    html += `
        <form method='GET'>
            <input type='text' name='id' placeholder='输入用户名' value='${id || ''}' />
            <div style="margin-top: 10px;">
                <input type='submit' value='查询' />
                <input type='button' value='重置' onclick="window.location.href='http://localhost:${PORT}/sql_injection/target5'" />
            </div>
        </form>
        </div>
        </body>
        </html>
    `;
    
    res.send(html);
});

// 靶场6：堆叠查询注入
app.get('/sql_injection/target6', async (req, res) => {
    const id = req.query.id;
    let html = `
        <!DOCTYPE html>
        <html lang="zh-CN">
        <head>
            <meta charset="UTF-8">
            <meta name="viewport" content="width=device-width, initial-scale=1.0">
            <title>SQL注入靶场6：堆叠查询注入</title>
            ${sqlInjectionCSS}
        </head>
        <body>
            <div class="container">
                <h1>SQL注入靶场6：堆叠查询注入</h1>
                <div class="target-info">
                    <span class="difficulty hard">困难</span>
                    <p>目标：从MySQL数据库中获取flag</p>
                    <p>描述：这是一个堆叠查询注入靶场，允许执行多个SQL语句。</p>
                </div>
                <p>请输入用户名查询用户信息：</p>
    `;
    
    if (id) {
        const query = `SELECT * FROM users_6 WHERE username = '${id}'`;
        html += `<div class="sql-statement">Your sql statement is ${query}</div>`;
        
        let results = [];
        
        try {
            // 执行MySQL查询
            results = await executeMysqlQuery(query);
            
            // 显示查询结果
            if (results.length > 0) {
                html += `<h3>查询结果：</h3>`;
                html += `<div class="query-results">`;
                results.forEach(row => {
                    html += `<div class="result-row">`;
                    for (const [key, value] of Object.entries(row)) {
                        html += `<div class="result-field"><strong>${key}:</strong> ${value}</div>`;
                    }
                    html += `</div>`;
                });
                html += `</div>`;
            }
            
            // 检查堆叠查询
            if (id.includes(';')) {
                // 从MySQL数据库中读取flag
                const flagResults = await executeMysqlQuery('SELECT flag_value FROM flag_6 LIMIT 1');
                if (flagResults.length > 0) {
                    html += `<h3 class="success">🎉 成功！找到Flag：${flagResults[0].flag_value}</h3>`;
                }
            }
        } catch (err) {
            console.error('数据库查询错误：', err);
            html += `<p class="error">数据库查询错误：${err.message}</p>`;
        }
    }
    
    html += `
        <form method='GET'>
            <input type='text' name='id' placeholder='输入用户名' value='${id || ''}' />
            <div style="margin-top: 10px;">
                <input type='submit' value='查询' />
                <input type='button' value='重置' onclick="window.location.href='http://localhost:${PORT}/sql_injection/target6'" />
            </div>
        </form>
        </div>
        </body>
        </html>
    `;
    
    res.send(html);
});

// 启动服务器
app.listen(PORT, '0.0.0.0', () => {
    console.log(`网络安全攻防竞赛系统后端服务已启动，端口: ${PORT}`);
    console.log(`API地址: http://localhost:${PORT}/api`);
    console.log(`前端页面: http://localhost:${PORT}/login_system.html`);
    console.log(`局域网访问地址: http://192.168.255.23:${PORT}/login_system.html`);
    console.log(`滚榜页面: http://192.168.255.23:${PORT}/acm_scoreboard.html`);
});
