# 考试系统整合版

## 一、系统简介

这是一个功能完整的在线考试系统，支持实时监控、计时考试、题目管理、用户管理等核心功能。系统采用前后端分离架构，具有良好的扩展性和易用性。

## 二、核心功能

### 1. 用户管理
- 用户注册和登录
- 角色权限管理（管理员/学生）
- 密码加密存储
- 登录状态管理

### 2. 考试管理
- 实时监控功能
- 精确的考试时间控制
- 考试开始/结束自动控制
- 考试状态实时更新

### 3. 题目管理
- 题目创建和编辑
- 题目分类管理
- 题目难度设置
- 题目批量导入导出

### 4. 答题系统
- 计时答题模式
- 实时提交答案
- 答题过程监控
- 自动评分功能

### 5. 成绩统计
- 实时排行榜
- 成绩分析报告
- 提交记录查询
- 历史成绩对比

### 6. 管理员功能
- 系统配置管理
- 用户权限管理
- 考试参数设置
- 实时监控面板

## 三、技术栈

### 前端
- HTML5 + CSS3 + JavaScript
- 原生JavaScript实现，无框架依赖
- WebSocket支持实时通信

### 后端
- Node.js + Express
- SQLite数据库
- JSON文件存储
- JWT身份验证

### 核心文件
- `merged_server1.js` - 主服务器程序
- `problem_solve_timed.html` - 计时答题页面
- `login_system.html` - 登录系统
- `admin_panel.html` - 管理员面板

## 四、部署步骤

### 1. 环境准备
- 安装Node.js 14+版本
- 安装依赖包：`npm install`

### 2. 配置系统
- 编辑 `merged_server1.js` 中的考试时间配置（第356-394行）
- 修改 `config.js` 中的系统参数
- 配置 `data/flag_config.json` 设置标志参数

### 3. 初始化数据
- 执行 `node init-db.js` 初始化数据库
- 执行 `node create_admin.js` 创建管理员账户

### 4. 启动系统
```bash
# 直接启动
node merged_server1.js

# 或使用启动脚本
node start_server.js
```

### 5. 访问系统
- 访问首页：`http://localhost:3000`
- 管理员登录：`http://localhost:3000/admin_panel.html`
- 学生登录：`http://localhost:3000/login_system.html`

## 五、使用说明

### 1. 管理员操作
1. 使用管理员账户登录 `admin_panel.html`
2. 设置考试时间和参数
3. 管理题目和用户
4. 实时监控考试状态

### 2. 学生操作
1. 注册账号后自动跳转到 `problem_solve_timed.html`
2. 等待考试开始
3. 在规定时间内完成答题
4. 查看实时排行榜

### 3. 考试流程
1. 管理员设置考试时间
2. 学生登录系统
3. 考试开始前，学生处于等待状态
4. 考试开始后，自动进入答题界面
5. 答题过程中实时提交答案
6. 考试结束后，自动结束答题并显示成绩

## 六、目录结构

```
├── config/            # 配置文件
│   └── database.js    # 数据库配置
├── data/              # 数据文件
│   ├── problems.json  # 题目数据
│   ├── users.json     # 用户数据
│   ├── submissions.json # 提交记录
│   ├── database.sqlite # SQLite数据库
│   └── backups/       # 备份文件
├── models/            # 数据模型
│   ├── User.js        # 用户模型
│   ├── Problem.js     # 题目模型
│   └── Submission.js  # 提交模型
├── static/            # 静态资源
├── acm_scoreboard.html # 排行榜页面
├── admin_panel.html   # 管理员面板
├── index.html         # 系统首页
├── login_system.html  # 登录系统
├── merged_server1.js  # 主服务器程序
├── problem_manager.html # 题目管理
├── problem_solve.html # 答题页面
├── problem_solve_timed.html # 计时答题页面
└── README.md          # 系统说明
```

## 七、系统配置

### 考试时间配置
在 `merged_server1.js` 文件中修改以下参数：
```javascript
const EXAM_CONFIG = {
    start: { hour: 20, minute: 0 },   // 考试开始时间
    end: { hour: 21, minute: 30 },    // 考试结束时间
    duration: 90,                     // 考试时长（分钟）
    date: new Date().setHours(0, 0, 0, 0) // 考试日期
};
```

### 系统参数配置
在 `config.js` 文件中修改系统参数：
```javascript
const CONFIG = {
    PORT: 3000,                       // 服务器端口
    SECRET_KEY: 'your-secret-key',    // JWT密钥
    DATABASE_URL: './data/database.sqlite' // 数据库路径
};
```

## 八、常见问题

### 1. 考试开始后无法答题
- 检查考试时间设置是否正确
- 刷新页面重新进入
- 检查浏览器控制台是否有错误

### 2. 实时监控显示异常
- 检查WebSocket连接是否正常
- 确保服务器正在运行
- 检查网络连接

### 3. 管理员登录失败
- 确认管理员账户已创建
- 检查密码是否正确
- 查看服务器日志获取详细错误

### 4. 考试时间不准确
- 检查服务器时间是否正确
- 确保系统时间同步
- 重新设置考试时间参数

## 九、维护说明

### 1. 数据备份
- 定期备份 `data/` 目录
- 特别注意 `database.sqlite` 文件
- 启用自动备份功能

### 2. 日志管理
- 查看服务器控制台输出
- 监控系统性能
- 定期清理日志文件

### 3. 安全维护
- 定期更新密码
- 限制管理员账户数量
- 监控异常登录尝试

### 4. 性能优化
- 优化数据库查询
- 减少不必要的网络请求
- 优化前端渲染性能

## 十、更新日志

### v1.0.0
- 初始版本发布
- 完成核心功能开发
- 支持实时监控
- 支持计时考试

### v1.1.0
- 优化用户界面
- 增强实时监控功能
- 修复已知bug
- 提高系统稳定性

### v1.2.0
- 增加题目管理功能
- 优化成绩统计
- 支持批量导入题目
- 增强安全性

## 十一、命令参考

| 命令 | 说明 |
|------|------|
| `node merged_server1.js` | 启动主服务器 |
| `node start_server.js` | 使用启动脚本启动 |
| `node init-db.js` | 初始化数据库 |
| `node create_admin.js` | 创建管理员账户 |
| `node add_admin_simple.js` | 简单添加管理员 |

## 十二、联系方式

如有问题或建议，请联系系统管理员。

---

**考试系统整合版** - 提供高效、稳定的在线考试解决方案
