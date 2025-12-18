const bcrypt = require('bcrypt');
const fs = require('fs');
const path = require('path');

// 用户数据文件路径
const USERS_FILE = path.join(__dirname, 'data', 'users.json');

// 新管理员账户信息
const newAdmin = {
    id: 'admin2',
    username: 'admin2',
    password: 'admin2', // 原始密码，将被加密
    role: 'admin',
    profile: {
        name: '管理员2',
        team: '管理团队',
        avatar: 'https://via.placeholder.com/150',
        displayName: 'admin2',
        bio: '',
        website: ''
    },
    registeredAt: new Date().toISOString(),
    score: 0,
    security: {
        updatedAt: new Date().toISOString(),
        loginAttempts: 0,
        lockedUntil: null,
        createdAt: new Date().toISOString(),
        lastLoginAt: null
    },
    statistics: {
        totalScore: 0,
        solvedProblems: 0,
        submissions: 0,
        acceptedSubmissions: 0,
        solvedCount: 0,
        submissionCount: 0,
        firstLoginAt: new Date().toISOString(),
        lastLoginAt: new Date().toISOString(),
        loginStreak: 0,
        maxLoginStreak: 0,
        lastSolveAt: null
    },
    preferences: {
        theme: 'dark',
        language: 'zh-CN',
        notifications: {
            email: true,
            push: true,
            problemUpdates: true
        }
    },
    solvedProblems: []
};

async function createAdminAccount() {
    try {
        // 读取现有用户数据
        const users = JSON.parse(fs.readFileSync(USERS_FILE, 'utf8'));
        
        // 检查用户名是否已存在
        const existingUser = users.find(user => user.username === newAdmin.username);
        if (existingUser) {
            console.log(`用户名 ${newAdmin.username} 已存在`);
            return;
        }
        
        // 加密密码
        const saltRounds = 12;
        const hashedPassword = await bcrypt.hash(newAdmin.password, saltRounds);
        
        // 更新新管理员账户的密码
        newAdmin.password = hashedPassword;
        
        // 添加新管理员账户到用户列表
        users.push(newAdmin);
        
        // 保存更新后的用户数据
        fs.writeFileSync(USERS_FILE, JSON.stringify(users, null, 2));
        
        console.log(`✅ 已成功创建新管理员账户:`);
        console.log(`   用户名: ${newAdmin.username}`);
        console.log(`   密码: admin2`);
        console.log(`   角色: ${newAdmin.role}`);
        console.log(`   账户ID: ${newAdmin.id}`);
    } catch (error) {
        console.error('❌ 创建管理员账户失败:', error);
    }
}

// 执行创建管理员账户函数
createAdminAccount();
