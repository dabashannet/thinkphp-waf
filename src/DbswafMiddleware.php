<?php
declare(strict_types=1);

namespace Dabashan\BtThinkphpWaf;

/**
 * DbswafMiddleware - 纯遥测中间件
 * 兼容 ThinkPHP 6.x / 8.x
 *
 * 安装方式：
 *   TP6/TP8: 将类名加入 app/middleware.php 全局中间件数组
 *   示例：\Dabashan\BtThinkphpWaf\DbswafMiddleware::class
 *
 * 职责（仅遥测，不拦截）：
 *   1. 始终放行所有请求（实际防护由 Nginx access_by_lua 层承担）
 *   2. 收集请求遥测数据（时间、IP、URI、方法、状态码、响应时间）
 *   3. 异常行为标记（仅记录，不拦截）
 *   4. 内存缓冲批量写入减少文件 IO
 *
 * TP8 兼容说明：
 *   - handle($request, \Closure $next) 签名在 TP6/TP8 均适用
 *   - pathinfo() 在 TP6/TP8 Request 中均可用
 *   - Response::getCode() 在 TP6/TP8 均可用
 */
class DbswafMiddleware
{
    /** @var string dbswaf 数据目录 */
    private string $wafDir = '/www/server/dbswaf';

    /** @var array 从配置文件加载的配置 */
    private array $config = [];

    /** @var float 请求开始时间 */
    private float $startTime = 0.0;

    /** @var array 内存中缓冲的遥测日志行 */
    private static array $telemetryBuffer = [];

    /** @var bool 是否已注册 shutdown 函数 */
    private static bool $shutdownRegistered = false;

    // TP6 中间件入口
    public function handle($request, \Closure $next)
    {
        $this->startTime = microtime(true);

        if (empty($this->config)) {
            $this->loadConfig();
        }

        // 始终放行——实际防护由 Nginx Lua 层负责
        $response = $next($request);

        $this->collectTelemetry($request, $response);

        return $response;
    }

    /**
     * 收集遥测数据（不阻断请求）
     */
    private function collectTelemetry($request, $response): void
    {
        try {
            $endTime        = microtime(true);
            $responseTimeMs = round(($endTime - $this->startTime) * 1000, 2);
            $statusCode     = $this->getStatusCode($response);
            $ip             = $this->getClientIp($request);
            $uri            = $this->getUri($request);
            $method         = $_SERVER['REQUEST_METHOD'] ?? 'GET';
            $domain         = $_SERVER['HTTP_HOST'] ?? '';
            $ua             = $_SERVER['HTTP_USER_AGENT'] ?? '-';

            $record = [
                'time'             => date('Y-m-d H:i:s'),
                'ip'               => $ip,
                'domain'           => $domain,
                'method'           => $method,
                'uri'              => $uri,
                'status_code'      => $statusCode,
                'response_time_ms' => $responseTimeMs,
                'source'           => 'thinkphp-middleware',
            ];

            // 异常行为检测（仅标记，不拦截）
            $anomaly = $this->detectAnomalies($ip, $uri, $ua, $method);
            if ($anomaly !== null) {
                $record['anomaly'] = $anomaly;
            }

            // 写入内存缓冲
            $logDir  = $this->wafDir . '/logs';
            $logFile = $logDir . '/telemetry_tp_' . date('Ymd') . '.log';

            self::$telemetryBuffer[$logFile][] = json_encode($record, JSON_UNESCAPED_UNICODE);

            // 缓冲达到阈值时立即刷写
            $bufferSize = (int)($this->config['telemetry_buffer_size'] ?? 50);
            if (isset(self::$telemetryBuffer[$logFile]) && count(self::$telemetryBuffer[$logFile]) >= $bufferSize) {
                $this->flushBuffer($logFile, $logDir);
            }

            // 注册进程结束时批量写入
            if (!self::$shutdownRegistered) {
                self::$shutdownRegistered = true;
                $wafDir = $this->wafDir;
                register_shutdown_function(static function () use ($wafDir) {
                    foreach (self::$telemetryBuffer as $file => $lines) {
                        if (empty($lines)) {
                            continue;
                        }
                        $dir = dirname($file);
                        if (!is_dir($dir)) {
                            @mkdir($dir, 0755, true);
                        }
                        @file_put_contents($file, implode("\n", $lines) . "\n", FILE_APPEND | LOCK_EX);
                    }
                    self::$telemetryBuffer = [];
                });
            }

            // 同时更新统计数据
            $this->updateStats($statusCode, (int)$responseTimeMs);

        } catch (\Throwable $e) {
            // 遥测失败不影响业务
        }
    }

    /**
     * 将单个文件的缓冲立即刷写到磁盘
     */
    private function flushBuffer(string $logFile, string $logDir): void
    {
        if (empty(self::$telemetryBuffer[$logFile])) {
            return;
        }

        if (!is_dir($logDir)) {
            @mkdir($logDir, 0755, true);
        }

        @file_put_contents(
            $logFile,
            implode("\n", self::$telemetryBuffer[$logFile]) . "\n",
            FILE_APPEND | LOCK_EX
        );

        self::$telemetryBuffer[$logFile] = [];
    }

    /**
     * 更新分钟级统计文件（与 dbswaf stats.lua 格式对齐）
     */
    private function updateStats(int $statusCode, int $durationMs): void
    {
        $statsDir  = $this->wafDir . '/stats';
        if (!is_dir($statsDir)) {
            @mkdir($statsDir, 0755, true);
        }

        $minuteKey = date('Ymd_Hi');
        $statFile  = "{$statsDir}/tp_{$minuteKey}.stat";

        $fp = @fopen($statFile, 'c+');
        if (!$fp) {
            return;
        }

        flock($fp, LOCK_EX);

        $content = fread($fp, 256);
        $parts   = array_pad(explode('|', trim($content)), 6, 0);

        $parts[0] = (int)$parts[0] + 1; // 总请求数

        if ($statusCode >= 500) {
            $parts[4] = (int)$parts[4] + 1;
        } elseif ($statusCode >= 400) {
            $parts[3] = (int)$parts[3] + 1;
        } elseif ($statusCode >= 300) {
            $parts[2] = (int)$parts[2] + 1;
        } else {
            $parts[1] = (int)$parts[1] + 1;
        }

        $parts[5] = (int)$parts[5] + $durationMs; // 累计响应时间(ms)

        ftruncate($fp, 0);
        rewind($fp);
        fwrite($fp, implode('|', $parts));

        flock($fp, LOCK_UN);
        fclose($fp);
    }

    /**
     * 异常行为检测（仅标记，不拦截）
     *
     * @return array|null 检测到异常时返回描述数组，否则返回 null
     */
    private function detectAnomalies(string $ip, string $uri, string $ua, string $method): ?array
    {
        // 空 UA 标记
        if (empty($ua) || $ua === '-') {
            return ['type' => 'empty_useragent', 'severity' => 'low'];
        }

        // 已知扫描工具特征（仅标记）
        $scannerPatterns = ['sqlmap', 'nikto', 'nmap', 'masscan', 'dirbuster', 'w3af', 'acunetix', 'nessus'];
        $uaLower = strtolower($ua);
        foreach ($scannerPatterns as $pattern) {
            if (str_contains($uaLower, $pattern)) {
                return ['type' => 'scanner_useragent', 'pattern' => $pattern, 'severity' => 'high'];
            }
        }

        // 路径穿越特征（仅标记）
        if (preg_match('/\.\.[\/\\\\]|%2e%2e/i', $uri)) {
            return ['type' => 'path_traversal', 'severity' => 'high'];
        }

        // 超长 URI（仅标记）
        if (strlen($uri) > 2048) {
            return ['type' => 'oversized_uri', 'length' => strlen($uri), 'severity' => 'medium'];
        }

        return null;
    }

    /**
     * 保留：从 dbswaf 全局配置读取参数，供应用使用
     */
    public function getConfig(): array
    {
        if (empty($this->config)) {
            $this->loadConfig();
        }
        return $this->config;
    }

    private function getStatusCode($response): int
    {
        if (is_object($response) && method_exists($response, 'getCode')) {
            return (int)$response->getCode();
        }
        if (is_object($response) && method_exists($response, 'getStatusCode')) {
            return (int)$response->getStatusCode();
        }
        return http_response_code() ?: 200;
    }

    private function getClientIp($request): string
    {
        $headers = [
            'HTTP_CF_CONNECTING_IP',
            'HTTP_X_REAL_IP',
            'HTTP_X_FORWARDED_FOR',
        ];

        foreach ($headers as $header) {
            $value = $_SERVER[$header] ?? '';
            if (!empty($value)) {
                $ip = trim(explode(',', $value)[0]);
                if (filter_var($ip, FILTER_VALIDATE_IP)) {
                    return $ip;
                }
            }
        }

        return $_SERVER['REMOTE_ADDR'] ?? '0.0.0.0';
    }

    private function getUri($request): string
    {
        if (is_object($request) && method_exists($request, 'pathinfo')) {
            return '/' . ltrim($request->pathinfo(), '/');
        }
        $uri = $_SERVER['REQUEST_URI'] ?? '/';
        $pos = strpos($uri, '?');
        return $pos !== false ? substr($uri, 0, $pos) : $uri;
    }

    private function loadConfig(): void
    {
        $defaults = [
            'waf_dir'               => '/www/server/dbswaf',
            'telemetry_enabled'     => true,
            'telemetry_buffer_size' => 50,
            'log_keep_days'         => 30,
            'monitor_slow_threshold' => 2000,
            'monitor_access_log'    => false,
        ];

        // 读取 dbswaf 全局配置（/www/server/dbswaf/conf/config.json）
        $globalConfig = '/www/server/dbswaf/conf/config.json';
        if (file_exists($globalConfig)) {
            $json = @json_decode(file_get_contents($globalConfig), true);
            if (is_array($json)) {
                $defaults = array_merge($defaults, $json);
            }
        }

        // 读取项目内的 config/dbswaf.php（优先级最高）
        $projectConfig = dirname(__DIR__) . '/config/dbswaf.php';
        if (file_exists($projectConfig)) {
            $cfg = @include $projectConfig;
            if (is_array($cfg)) {
                $defaults = array_merge($defaults, $cfg);
                if (!empty($cfg['waf_dir'])) {
                    $this->wafDir = $cfg['waf_dir'];
                }
            }
        }

        if (!empty($defaults['waf_dir'])) {
            $this->wafDir = $defaults['waf_dir'];
        }

        $this->config = $defaults;
    }
}
