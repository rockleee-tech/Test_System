const bcrypt = require('bcrypt');
const User = require('./models/User');

// 新管理员账户信息
const newAdmin = {
    id: 'admin2',
    username: 'admin2',
    password: 'admin2', // 原始密码，将被加密
    role: 'admin',
    score: 0,
    solved_problems: [],
    profile: {
        name: '管理员2',
        team: '管理团队',
        avatar: 'https://via.placeholder.com/150',
        displayName: 'admin2',
        bio: '',
        website: ''
    }
};

async function addAdminAccount() {
    try {
        console.log('正在连接数据库...');
        
        // 加密密码
        const saltRounds = 12;
        const hashedPassword = await bcrypt.hash(newAdmin.password, saltRounds);
        
        console.log('密码加密完成，正在创建管理员账户...');
        
        // 查找或创建管理员账户
        const [user, created] = await User.findOrCreate({
            where: { username: newAdmin.username },
            defaults: {
                id: newAdmin.id,
                password: hashedPassword,
                role: newAdmin.role,
                score: newAdmin.score,
                solved_problems: newAdmin.solved_problems,
                profile: newAdmin.profile
            }
        });
        
        if (created) {
            console.log('✅ 管理员账户已成功创建');
        } else {
            // 更新现有用户
            await user.update({
                password: hashedPassword,
                role: newAdmin.role,
                profile: newAdmin.profile
            });
            console.log('✅ 管理员账户已成功更新');
        }
        
        console.log('\n📋 管理员账户信息:');
        console.log('   用户名: admin2');
        console.log('   密码: admin2');
        console.log('   角色: admin');
        console.log('   权限: 与原管理员账户(admin)完全相同');
        console.log('   状态: 已添加到数据库');
        
        // 退出进程
        process.exit(0);
    } catch (error) {
        console.error('❌ 创建管理员账户失败:', error.message);
        console.error('   错误详情:', error.stack);
        
        // 退出进程
        process.exit(1);
    }
}

// 执行函数
addAdminAccount();
