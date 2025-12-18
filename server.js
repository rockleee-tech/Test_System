const express = require('express');
const fs = require('fs');
const path = require('path');
const cors = require('cors');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const multer = require('multer');
const app = express();
const PORT = process.env.PORT || 3003;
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

// JWT验证中间件
function authenticateToken(req, res, next) {
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.split(' ')[1];
    
    if (!token) {
        return res.status(401).json({ error: '访问令牌缺失' });
    }
    
    jwt.verify(token, JWT_SECRET, (err, user) => {
        if (err) {
            return res.status(403).json({ error: '令牌无效' });
        }
        req.user = user;
        next();
    });
}

// 管理员权限验证中间件
function requireAdmin(req, res, next) {
    const users = getUsers();
    const user = users.find(u => u.id === req.user.id);
    
    if (!user || user.role !== 'admin') {
        return res.status(403).json({ error: '需要管理员权限' });
    }
    
    next();
}

// 教师权限验证中间件
function requireTeacher(req, res, next) {
    const users = getUsers();
    const user = users.find(u => u.id === req.user.id);
    
    if (!user || (user.role !== 'admin' && user.role !== 'teacher')) {
        return res.status(403).json({ error: '需要教师权限' });
    }
    
    next();
}

// API路由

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
        
        const users = getUsers();
        
        if (users.find(u => u.username === username)) {
            return res.status(400).json({ error: '用户名已存在' });
        }
        
        // 密码加密
        const hashedPassword = await bcrypt.hash(password, 10);
        
        const newUser = {
            id: Date.now().toString(),
            username,
            password: hashedPassword,
            role,
            registeredAt: new Date().toISOString(),
            solvedProblems: [],
            score: 0
        };
        
        users.push(newUser);
        saveUsers(users);
        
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
        
        const users = getUsers();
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
        const token = jwt.sign({ id: user.id, username }, JWT_SECRET, { expiresIn: '24h' });
        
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
        res.status(500).json({ error: '服务器内部错误' });
    }
});

// 获取当前用户信息
app.get('/api/user', authenticateToken, (req, res) => {
    try {
        const users = getUsers();
        const user = users.find(u => u.id === req.user.id);
        
        if (!user) {
            return res.status(404).json({ error: '用户不存在' });
        }
        
        res.json({
            id: user.id,
            username: user.username,
            role: user.role,
            registeredAt: user.registeredAt,
            solvedProblems: user.solvedProblems,
            score: user.score
        });
    } catch (error) {
        console.error('获取用户信息错误:', error);
        res.status(500).json({ error: '服务器内部错误' });
    }
});

// 获取所有题目
app.get('/api/problems', (req, res) => {
    try {
        const problems = getProblems();
        res.json(problems);
    } catch (error) {
        console.error('获取题目错误:', error);
        res.status(500).json({ error: '服务器内部错误' });
    }
});

// 添加题目（教师功能）
// 创建题目（教师功能）- 支持PHP文件上传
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
        saveProblems(problems);
        
        res.status(201).json({
            message: '题目添加成功',
            problem: newProblem
        });
    } catch (error) {
        console.error('添加题目错误:', error);
        res.status(500).json({ error: '服务器内部错误' });
    }
});

// 更新题目（教师功能）
app.put('/api/problems/:id', authenticateToken, requireTeacher, (req, res) => {
    try {
        const { id } = req.params;
        const { title, description, difficulty, score, answer, input, output, sample } = req.body;
        
        if (!title || !description || !difficulty || !score || !answer) {
            return res.status(400).json({ error: '题目信息不完整' });
        }
        
        const problems = getProblems();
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
        
        saveProblems(problems);
        
        res.json({
            message: '题目更新成功',
            problem: problems[problemIndex]
        });
    } catch (error) {
        console.error('更新题目错误:', error);
        res.status(500).json({ error: '服务器内部错误' });
    }
});

// 删除题目（教师功能）
app.delete('/api/problems/:id', authenticateToken, requireTeacher, (req, res) => {
    try {
        const { id } = req.params;
        
        const problems = getProblems();
        const problemIndex = problems.findIndex(p => p.id === id);
        
        if (problemIndex === -1) {
            return res.status(404).json({ error: '题目不存在' });
        }
        
        const deletedProblem = problems[problemIndex];
        problems.splice(problemIndex, 1);
        saveProblems(problems);
        
        res.json({
            message: '题目删除成功',
            problem: deletedProblem
        });
    } catch (error) {
        console.error('删除题目错误:', error);
        res.status(500).json({ error: '服务器内部错误' });
    }
});

// 提交答案
app.post('/api/submissions', authenticateToken, async (req, res) => {
    try {
        const { problemId, answer } = req.body;
        
        if (!problemId || !answer) {
            return res.status(400).json({ error: '题目ID和答案不能为空' });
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
            // 从题目标题中提取靶场编号，例如 "SQL注入靶场1" -> "1"
            const targetMatch = problem.title.match(/靶场(\d+)/);
            if (targetMatch) {
                const targetId = targetMatch[1];
                // 从MySQL数据库中获取当前flag
                const currentFlag = await getTargetFlag(targetId);
                if (currentFlag) {
                    // 直接比较提交的答案和当前flag
                    isCorrect = answer.trim() === currentFlag;
                } else {
                    // 如果无法获取flag，使用原有的答案比较
                    isCorrect = answer.trim().toLowerCase() === problem.answer.toLowerCase();
                }
            } else {
                // 如果无法提取靶场编号，使用原有的答案比较
                isCorrect = answer.trim().toLowerCase() === problem.answer.toLowerCase();
            }
        } else {
            // 普通题目，使用原有的答案比较
            isCorrect = answer.trim().toLowerCase() === problem.answer.toLowerCase();
        }
        
        const submissions = getSubmissions();
        const newSubmission = {
            id: Date.now().toString(),
            userId: req.user.id,
            username: req.user.username,
            problemId,
            answer,
            isCorrect,
            submittedAt: new Date().toISOString()
        };
        
        submissions.push(newSubmission);
        saveSubmissions(submissions);
        
        // 如果答案正确，更新用户信息
        if (isCorrect) {
            users[userIndex].solvedProblems.push(problemId);
            // 初始化score属性（如果不存在）
            if (!users[userIndex].score) {
                users[userIndex].score = 0;
            }
            users[userIndex].score += problem.score;
            saveUsers(users);
        }
        
        res.status(201).json({
            message: isCorrect ? '答案正确！' : '答案错误',
            isCorrect,
            submission: newSubmission
        });
    } catch (error) {
        console.error('提交答案错误:', error);
        res.status(500).json({ error: '服务器内部错误' });
    }
});

// 获取排行榜
app.get('/api/leaderboard', (req, res) => {
    try {
        const users = getUsers();
        const problems = getProblems();
        
        const leaderboard = users
            .map(user => {
                // 获取用户已解决的题目详情
                const solvedProblems = user.solvedProblems || user.statistics?.solvedProblems || [];
                const userScore = user.score || user.statistics?.totalScore || 0;
                
                const solvedProblemDetails = solvedProblems.map(problemId => {
                    const problem = problems.find(p => p.id === problemId);
                    return problem ? {
                        id: problem.id,
                        title: problem.title,
                        score: problem.score
                    } : null;
                }).filter(Boolean); // 过滤掉null值
                
                return {
                    id: user.id,
                    username: user.username,
                    solvedCount: solvedProblems.length,
                    score: userScore,
                    solvedProblems: solvedProblemDetails
                };
            })
            .sort((a, b) => {
                // 先按分数排序，分数相同按解题数量排序
                if (b.score !== a.score) {
                    return b.score - a.score;
                }
                return b.solvedCount - a.solvedCount;
            });
        
        res.json(leaderboard);
    } catch (error) {
        console.error('获取排行榜错误:', error);
        res.status(500).json({ error: '服务器内部错误' });
    }
});

// 获取用户提交记录
app.get('/api/submissions/:userId', authenticateToken, (req, res) => {
    try {
        const { userId } = req.params;
        
        // 只有用户本人可以查看自己的提交记录
        if (req.user.id !== userId) {
            return res.status(403).json({ error: '无权访问此提交记录' });
        }
        
        const submissions = getSubmissions();
        const userSubmissions = submissions.filter(s => s.userId === userId);
        
        res.json(userSubmissions);
    } catch (error) {
        console.error('获取提交记录错误:', error);
        res.status(500).json({ error: '服务器内部错误' });
    }
});

// 重置用户进度
app.post('/api/users/:userId/reset-progress', authenticateToken, (req, res) => {
    try {
        const { userId } = req.params;
        
        // 只有用户本人可以重置自己的进度
        if (req.user.id !== userId) {
            return res.status(403).json({ error: '无权重置此用户的进度' });
        }
        
        const users = getUsers();
        const userIndex = users.findIndex(u => u.id === userId);
        
        if (userIndex === -1) {
            return res.status(404).json({ error: '用户不存在' });
        }
        
        // 重置用户的解题进度
        users[userIndex].solvedProblems = [];
        users[userIndex].score = 0;
        
        saveUsers(users);
        
        res.json({
            message: '进度重置成功',
            user: {
                id: users[userIndex].id,
                username: users[userIndex].username,
                solvedProblems: users[userIndex].solvedProblems,
                score: users[userIndex].score
            }
        });
    } catch (error) {
        console.error('重置进度错误:', error);
        res.status(500).json({ error: '服务器内部错误' });
    }
});

// 获取所有提交记录（教师功能）
app.get('/api/submissions', authenticateToken, requireTeacher, (req, res) => {
    try {
        const submissions = getSubmissions();
        res.json(submissions);
    } catch (error) {
        console.error('获取提交记录错误:', error);
        res.status(500).json({ error: '服务器内部错误' });
    }
});

// 获取滚榜数据
app.get('/api/rollboard', (req, res) => {
    try {
        const users = getUsers();
        const submissions = getSubmissions();
        const problems = getProblems();
        
        console.log('获取滚榜数据 - 用户数:', users.length, ', 提交记录数:', submissions.length, ', 题目数:', problems.length);
        
        // 按时间排序的提交记录
        const sortedSubmissions = submissions
            .filter(s => s.isCorrect) // 只考虑正确的提交
            .sort((a, b) => new Date(a.submittedAt) - new Date(b.submittedAt));
        
        console.log('正确提交记录数:', sortedSubmissions.length);
        
        // 构建滚榜事件
        const events = [];
        const userScores = {};
        
        // 初始化用户分数
        users.forEach(user => {
            userScores[user.id] = {
                username: user.username,
                score: 0,
                solvedCount: 0,
                solvedProblems: []
            };
        });
        
        // 处理每个正确的提交
        sortedSubmissions.forEach(submission => {
            const problem = problems.find(p => p.id === submission.problemId);
            if (!problem) {
                console.log('未找到题目:', submission.problemId);
                return;
            }
            
            // 如果用户之前没有解决过这个题目
            if (!userScores[submission.userId].solvedProblems.includes(submission.problemId)) {
                userScores[submission.userId].score += problem.score;
                userScores[submission.userId].solvedCount += 1;
                userScores[submission.userId].solvedProblems.push(submission.problemId);
                
                // 添加滚榜事件
                events.push({
                    type: 'accepted',
                    userId: submission.userId,
                    username: submission.username,
                    problemId: submission.problemId,
                    problemTitle: problem.title,
                    score: problem.score,
                    totalScore: userScores[submission.userId].score,
                    solvedCount: userScores[submission.userId].solvedCount,
                    time: submission.submittedAt
                });
            }
        });
        
        // 获取当前排行榜
        const leaderboard = Object.values(userScores)
            .sort((a, b) => {
                if (b.score !== a.score) {
                    return b.score - a.score;
                }
                return b.solvedCount - a.solvedCount;
            });
        
        console.log('滚榜事件数:', events.length, ', 排行榜用户数:', leaderboard.length);
        
        res.json({
            events,
            leaderboard,
            timestamp: new Date().toISOString()
        });
    } catch (error) {
        console.error('获取滚榜数据错误:', error);
        res.status(500).json({ error: '服务器内部错误', details: error.message });
    }
});

// 读取PHP文件内容
app.get('/api/php-file/:filename', authenticateToken, requireTeacher, (req, res) => {
    try {
        const { filename } = req.params;
        
        // 安全检查：确保文件名不包含路径遍历字符
        if (filename.includes('..') || filename.includes('/') || filename.includes('\\')) {
            return res.status(400).json({ error: '无效的文件名' });
        }
        
        const filePath = path.join(__dirname, 'uploads', filename);
        
        // 检查文件是否存在
        if (!fs.existsSync(filePath)) {
            return res.status(404).json({ error: '文件不存在' });
        }
        
        // 读取文件内容
        const fileContent = fs.readFileSync(filePath, 'utf8');
        
        res.json({
            filename,
            content: fileContent
        });
    } catch (error) {
        console.error('读取PHP文件错误:', error);
        res.status(500).json({ error: '服务器内部错误' });
    }
});

// 导入MySQL库
const mysql = require('mysql2/promise');

// MySQL连接配置
const mysqlConfig = {
    host: 'localhost',
    user: 'root',
    password: 'root',
    database: 'sql_injection_targets',
    connectTimeout: 5000
};

// 初始化数据库
async function initializeDatabase() {
    try {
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
        
        // 创建表和测试数据
        await createTablesAndTestData();
    } catch (err) {
        console.error('数据库初始化错误:', err.message);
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
        
        // 创建users_1表
        await pool.execute(`
            CREATE TABLE IF NOT EXISTS users_1 (
                id INT PRIMARY KEY AUTO_INCREMENT,
                username VARCHAR(50) NOT NULL,
                password VARCHAR(50) NOT NULL
            )
        `);
        
        // 插入测试数据到users_1表
        await pool.execute(`
            INSERT IGNORE INTO users_1 (username, password) VALUES
            ('admin', 'admin123'),
            ('user1', 'user123'),
            ('user2', 'user456')
        `);
        
        // 创建flag_1表
        await pool.execute(`
            CREATE TABLE IF NOT EXISTS flag_1 (
                id INT PRIMARY KEY AUTO_INCREMENT,
                flag_value VARCHAR(100) NOT NULL
            )
        `);
        
        // 插入测试数据到flag_1表
        await pool.execute(`
            INSERT IGNORE INTO flag_1 (flag_value) VALUES
            ('FLAG{SQL_INJECTION_1_FLAG}')
        `);
        
        // 创建其他靶场的表和数据
        for (let i = 2; i <= 6; i++) {
            // 创建users_i表
            await pool.execute(`
                CREATE TABLE IF NOT EXISTS users_${i} (
                    id INT PRIMARY KEY AUTO_INCREMENT,
                    username VARCHAR(50) NOT NULL,
                    password VARCHAR(50) NOT NULL
                )
            `);
            
            // 插入测试数据到users_i表
            await pool.execute(`
                INSERT IGNORE INTO users_${i} (username, password) VALUES
                ('admin', 'admin123'),
                ('user1', 'user123'),
                ('user2', 'user456')
            `);
            
            // 创建flag_i表
            await pool.execute(`
                CREATE TABLE IF NOT EXISTS flag_${i} (
                    id INT PRIMARY KEY AUTO_INCREMENT,
                    flag_value VARCHAR(100) NOT NULL
                )
            `);
            
            // 插入测试数据到flag_i表
            await pool.execute(`
                INSERT IGNORE INTO flag_${i} (flag_value) VALUES
                ('FLAG{SQL_INJECTION_${i}_FLAG}')
            `);
        }
        
        console.log('表和测试数据创建成功');
        await pool.end();
    } catch (err) {
        console.error('创建表和测试数据错误:', err.message);
        if (pool) {
            await pool.end();
        }
    }
}

// 执行MySQL查询的辅助函数
async function executeMysqlQuery(query, params = []) {
    let pool = null;
    
    try {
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
        
        // 创建连接池
        pool = mysql.createPool({
            ...mysqlConfig,
            connectionLimit: 5,
            waitForConnections: true,
            queueLimit: 0
        });
        
        // 执行查询
        const [results] = await pool.execute(query, params);
        
        // 关闭连接池
        await pool.end();
        
        return results;
    } catch (err) {
        console.error('MySQL查询错误:', err.message);
        if (pool) {
            try {
                await pool.end();
            } catch (endErr) {
                console.error('关闭连接池错误:', endErr.message);
            }
        }
        return [];
    }
}

// 获取指定靶场的当前flag
async function getTargetFlag(targetId) {
    try {
        // 验证targetId是有效的数字，防止SQL注入
        const numericTargetId = parseInt(targetId);
        if (isNaN(numericTargetId) || numericTargetId < 1 || numericTargetId > 6) {
            console.error('无效的靶场ID:', targetId);
            return null;
        }
        
        // 构建安全的查询语句，已经通过验证，只允许flag_1到flag_6表
        const query = `SELECT flag_value FROM flag_${numericTargetId} LIMIT 1`;
        const results = await executeMysqlQuery(query);
        return results.length > 0 ? results[0].flag_value : null;
    } catch (err) {
        console.error('获取靶场flag错误:', err.message);
        return null;
    }
}

// SQL注入靶场路由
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
                <p>请输入用户ID查询用户信息：</p>
    `;
    
    if (id) {
            const query = `SELECT * FROM users_1 WHERE id = ${id}`;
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
        <div style="margin-top: 10px;">
            <input type='button' value='重置' onclick="window.location.href='http://localhost:3003/sql_injection/target1'" />
        </div>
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
                    <p>描述：这是一个数字型注入靶场，演示了没有引号包裹的数值参数如何被注入。</p>
                </div>
                <p>请输入用户ID查询用户信息：</p>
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
        <div style="margin-top: 10px;">
            <input type='button' value='重置' onclick="window.location.href='http://localhost:3003/sql_injection/target2'" />
        </div>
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
                <p>请输入用户ID查询用户信息：</p>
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
        <div style="margin-top: 10px;">
            <input type='button' value='重置' onclick="window.location.href='http://localhost:3003/sql_injection/target3'" />
        </div>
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
                    <p>描述：这是一个布尔盲注靶场，通过观察页面返回结果的真假来推断数据库信息。</p>
                </div>
                <p>请输入用户ID查询用户是否存在：</p>
    `;
    
    if (id) {
        const query = `SELECT * FROM users_4 WHERE id = ${id}`;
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
            const booleanBlindPatterns = ["and ", "or ", "not ", "like ", "regexp ", "substr\(", "ascii\(", "length\("];
            const hasBooleanBlind = booleanBlindPatterns.some(pattern => 
                id.toLowerCase().includes(pattern)
            );
            
            if (hasBooleanBlind) {
                // 从MySQL数据库中读取flag
                const flagResults = await executeMysqlQuery('SELECT flag_value FROM flag_4 LIMIT 1');
                if (flagResults.length > 0) {
                    html += `<h3 class="success">🎉 成功！找到Flag：${flagResults[0].flag_value}</h3>`;
                }
            } else {
                // 正常布尔返回
                html += exists ? 
                    `<h3 class="success">✅ 用户存在！</h3>` : 
                    `<h3 class="error">❌ 用户不存在！</h3>`;
            }
        } catch (err) {
            console.error('数据库查询错误：', err);
            html += `<p class="error">数据库查询错误：${err.message}</p>`;
        }
    }
    
    html += `
        <div style="margin-top: 10px;">
            <input type='button' value='重置' onclick="window.location.href='http://localhost:3003/sql_injection/target4'" />
        </div>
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
                    <p>描述：这是一个时间盲注靶场，通过观察页面响应时间来推断数据库信息。</p>
                </div>
                <p>请输入用户ID查询用户信息：</p>
    `;
    
    if (id) {
        const query = `SELECT * FROM users_5 WHERE id = ${id}`;
        html += `<div class="sql-statement">Your sql statement is ${query}</div>`;
        
        // 检查时间盲注
        const timeBlindPatterns = ["sleep\(", "benchmark\(", "waitfor delay ", "pg_sleep\("];
        const hasTimeBlind = timeBlindPatterns.some(pattern => 
            id.toLowerCase().includes(pattern)
        );
        
        if (hasTimeBlind) {
            // 模拟时间延迟
            setTimeout(async () => {
                html += `<p class="warning">⏰ 检测到时间延迟...</p>`;
                
                try {
                    // 执行MySQL查询
                    const results = await executeMysqlQuery(query);
                    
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
                    
                    // 从MySQL数据库中读取flag
                    const flagResults = await executeMysqlQuery('SELECT flag_value FROM flag_5 LIMIT 1');
                    if (flagResults.length > 0) {
                        html += `<h3 class="success">🎉 成功！找到Flag：${flagResults[0].flag_value}</h3>`;
                    }
                } catch (err) {
                    console.error('数据库查询错误：', err);
                    html += `<p class="error">数据库查询错误：${err.message}</p>`;
                }
                
                html += `
                    <form method='GET'>
                        <input type='text' name='id' placeholder='输入用户ID' value='${id || ''}' />
                        <div style="margin-top: 10px;">
                            <input type='submit' value='查询' />
                            <input type='button' value='重置' onclick="window.location.href='http://localhost:3003/sql_injection/target5'" />
                        </div>
                    </form>
                    </div>
                    </body>
                    </html>
                `;
                
                res.send(html);
            }, 1000);
            return;
        } else {
            // 正常查询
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
            } catch (err) {
                console.error('数据库查询错误：', err);
                html += `<p class="error">数据库查询错误：${err.message}</p>`;
            }
        }
    }
    
    html += `
        <div style="margin-top: 10px;">
            <input type='button' value='重置' onclick="window.location.href='http://localhost:3003/sql_injection/target5'" />
        </div>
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
                <p>请输入用户ID查询用户信息：</p>
    `;
    
    if (id) {
        const query = `SELECT * FROM users_6 WHERE id = ${id}`;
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
                html += `<p class="warning">⚠️  检测到多个查询语句...</p>`;
                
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
        <div style="margin-top: 10px;">
            <input type='button' value='重置' onclick="window.location.href='http://localhost:3003/sql_injection/target6'" />
        </div>
        </div>
        </body>
        </html>
    `;
    
    res.send(html);
});

// 健康检查端点
app.get('/api/health', (req, res) => {
    res.json({
        status: 'ok',
        timestamp: new Date().toISOString(),
        uptime: process.uptime()
    });
});

// 启动服务器
const server = app.listen(PORT, '0.0.0.0', async () => {
    console.log(`网络安全攻防竞赛系统后端服务已启动，端口: ${PORT}`);
    console.log(`API地址: http://localhost:${PORT}/api`);
    console.log(`前端页面: http://localhost:${PORT}/login_system.html`);
    console.log(`局域网访问地址: http://192.168.255.23:${PORT}/login_system.html`);
        console.log(`滚榜页面: http://192.168.255.23:${PORT}/acm_scoreboard.html`);
    
    // 初始化数据库
    await initializeDatabase();
});

// 添加错误处理
server.on('error', (error) => {
    console.error('服务器错误:', error);
});

// 添加未捕获异常处理
process.on('uncaughtException', (error) => {
    console.error('未捕获的异常:', error);
});

// 添加未处理的Promise拒绝
process.on('unhandledRejection', (reason, promise) => {
    console.error('未处理的Promise拒绝:', reason);
});