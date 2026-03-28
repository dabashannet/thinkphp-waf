<?php
/**
 * dbswaf WAF 插件 - ThinkPHP 集成配置
 *
 * 此文件应放置于 ThinkPHP 项目的 config/ 目录下：
 *   TP5: application/extra/dbswaf.php（或 config/dbswaf.php）
 *   TP6: config/dbswaf.php
 */

return [

    // WAF 总开关
    'enable' => true,

    // 宝塔 WAF 数据目录
    'waf_dir' => '/www/server/btwaf',

    // CC 防护开关
    'cc_enable' => true,

    // 时间窗口内最大允许请求数
    'cc_limit' => 100,

    // 统计时间窗口（秒）
    'cc_window' => 60,

    // 触发 CC 后的封禁时长（秒）
    'cc_ban_time' => 600,

    // URL 路径规则检测
    'url_enable' => true,

    // POST 请求体规则检测
    'post_enable' => true,

    // User-Agent 规则检测
    'ua_enable' => true,

    // ThinkPHP 专项规则检测（强烈建议保持开启）
    'thinkphp_enable' => true,

    // 慢请求记录阈值（毫秒）
    'monitor_slow_threshold' => 2000,

    // 是否开启完整访问日志（生产环境建议关闭）
    'monitor_access_log' => false,

    // IP 白名单（跳过所有 WAF 检测，支持精确 IP 和 CIDR）
    'white_ips' => [
        '127.0.0.1',
        '::1',
    ],

    // URL 白名单（正则表达式，匹配则跳过规则检测）
    'white_urls' => [],

    // 攻击日志保留天数（0 表示不自动清理）
    'log_keep_days' => 30,
];
