const fs = require('fs');
const path = require('path');
const sequelize = require('./config/database');

// 导入模型
const User = require('./models/User');
const Problem = require('./models/Problem');
const Submission = require('./models/Submission');
const Contest = require('./models/Contest');

// 初始化数据库
async function initDatabase() {
  try {
    console.log('🔄 正在初始化数据库...');
    
    // 同步数据库表
    await sequelize.sync({
      force: false, // 设置为true会删除现有表并重新创建
      alter: true,  // 设置为true会修改现有表结构
    });
    
    console.log('✅ 数据库表同步成功');
    
    // 迁移现有数据
    await migrateExistingData();
    
    console.log('✅ 现有数据迁移成功');
    
    console.log('🎉 数据库初始化完成');
    
  } catch (error) {
    console.error('❌ 数据库初始化失败:', error);
    process.exit(1);
  } finally {
    // 关闭数据库连接
    await sequelize.close();
  }
}

// 迁移现有数据
async function migrateExistingData() {
  console.log('🔄 正在迁移现有数据...');
  
  // 迁移用户数据
  await migrateUsers();
  
  // 迁移题目数据
  await migrateProblems();
  
  // 迁移提交记录
  await migrateSubmissions();
  
  // 迁移考试配置
  await migrateContests();
}

// 迁移用户数据
async function migrateUsers() {
  console.log('🔄 正在迁移用户数据...');
  
  const usersFile = path.join(__dirname, 'data', 'users.json');
  
  if (fs.existsSync(usersFile)) {
    const users = JSON.parse(fs.readFileSync(usersFile, 'utf8'));
    
    for (const user of users) {
      // 检查用户是否已存在
      const existingUser = await User.findOne({ where: { id: user.id } });
      if (!existingUser) {
        // 将用户数据转换为数据库模型格式
        const dbUser = {
          id: user.id,
          username: user.username,
          password: user.password,
          role: user.role,
          solved_problems: user.solvedProblems || [],
          score: user.score || 0,
          registered_at: user.registeredAt ? new Date(user.registeredAt) : new Date(),
          profile: user.profile || {},
        };
        
        await User.create(dbUser);
        console.log(`✅ 迁移用户成功: ${user.username}`);
      } else {
        console.log(`⚠️ 用户已存在，跳过迁移: ${user.username}`);
      }
    }
  } else {
    console.log('⚠️ 未找到用户数据文件，跳过迁移');
  }
}

// 迁移题目数据
async function migrateProblems() {
  console.log('🔄 正在迁移题目数据...');
  
  const problemsFile = path.join(__dirname, 'data', 'problems.json');
  
  if (fs.existsSync(problemsFile)) {
    const problems = JSON.parse(fs.readFileSync(problemsFile, 'utf8'));
    
    for (const problem of problems) {
      // 检查题目是否已存在
      const existingProblem = await Problem.findOne({ where: { id: problem.id } });
      if (!existingProblem) {
        // 将题目数据转换为数据库模型格式
        const dbProblem = {
          id: problem.id,
          title: problem.title,
          description: problem.description,
          difficulty: problem.difficulty,
          score: problem.score,
          answer: problem.answer,
          input: problem.input || '',
          output: problem.output || '',
          sample: problem.sample || '',
          hint: problem.hint || '',
          category: problem.category || 'web',
          tags: problem.tags || [],
        };
        
        await Problem.create(dbProblem);
        console.log(`✅ 迁移题目成功: ${problem.title}`);
      } else {
        console.log(`⚠️ 题目已存在，跳过迁移: ${problem.title}`);
      }
    }
  } else {
    console.log('⚠️ 未找到题目数据文件，跳过迁移');
  }
}

// 迁移提交记录
async function migrateSubmissions() {
  console.log('🔄 正在迁移提交记录...');
  
  const submissionsFile = path.join(__dirname, 'data', 'submissions.json');
  
  if (fs.existsSync(submissionsFile)) {
    const submissions = JSON.parse(fs.readFileSync(submissionsFile, 'utf8'));
    
    for (const submission of submissions) {
      // 检查提交记录是否已存在
      const existingSubmission = await Submission.findOne({ where: { id: submission.id } });
      if (!existingSubmission) {
        // 将提交记录转换为数据库模型格式
        const dbSubmission = {
          id: submission.id,
          problem_id: submission.problemId,
          user_id: submission.userId,
          username: submission.username,
          answer: submission.answer,
          is_correct: submission.isCorrect,
          submitted_at: new Date(submission.submittedAt),
        };
        
        await Submission.create(dbSubmission);
        console.log(`✅ 迁移提交记录成功: ${submission.id}`);
      } else {
        console.log(`⚠️ 提交记录已存在，跳过迁移: ${submission.id}`);
      }
    }
  } else {
    console.log('⚠️ 未找到提交记录文件，跳过迁移');
  }
}

// 迁移考试配置
async function migrateContests() {
  console.log('🔄 正在迁移考试配置...');
  
  const contestsFile = path.join(__dirname, 'data', 'contests.json');
  
  if (fs.existsSync(contestsFile)) {
    const contests = JSON.parse(fs.readFileSync(contestsFile, 'utf8'));
    
    for (const contest of contests) {
      // 检查考试配置是否已存在
      const existingContest = await Contest.findOne({ where: { id: contest.id } });
      if (!existingContest) {
        // 将考试配置转换为数据库模型格式
        const dbContest = {
          id: contest.id,
          title: contest.title,
          start_time: new Date(contest.startTime),
          end_time: new Date(contest.endTime),
          duration: contest.duration,
          status: contest.status,
        };
        
        await Contest.create(dbContest);
        console.log(`✅ 迁移考试配置成功: ${contest.title}`);
      } else {
        console.log(`⚠️ 考试配置已存在，跳过迁移: ${contest.title}`);
      }
    }
  } else {
    console.log('⚠️ 未找到考试配置文件，跳过迁移');
  }
}

// 执行初始化
if (require.main === module) {
  initDatabase();
}

module.exports = initDatabase;
