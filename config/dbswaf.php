<?php
/**
 * dbswaf WAF 插件 - ThinkPHP 集成配置（纯遥测模式）
 *
 * 此文件应放置于 ThinkPHP 项目的 config/ 目录下：
 *   TP5: application/extra/dbswaf.php（或 config/dbswaf.php）
 *   TP6: config/dbswaf.php
 *
 * 注意：此包仅做遥测数据收集，实际防护由 Nginx Lua 层（dbswaf）承担。
 */

return [

    // 遥测总开关
    'enable' => true,

    // dbswaf 数据目录（宝塔 WAF 安装路径）
    'waf_dir' => '/www/server/dbswaf',

    // 遥测日志保留天数（0 表示不自动清理）
    'log_keep_days' => 30,

    // 内存缓冲区大小（条），达到此数量后立即刷写到磁盘
    // 较大值减少 IO 次数，较小值减少意外丢失的数据量
    'telemetry_buffer_size' => 50,

    // 慢请求记录阈值（毫秒）
    'monitor_slow_threshold' => 2000,

    // 是否开启完整访问日志（生产环境建议关闭，会增加 IO 压力）
    'monitor_access_log' => false,
];
