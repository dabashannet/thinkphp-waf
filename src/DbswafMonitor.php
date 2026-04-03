<?php
declare(strict_types=1);

namespace Dabashan\BtThinkphpWaf;

/**
 * DbswafMonitor - 纯遥测监控中间件
 * 兼容 ThinkPHP 6.x / 8.x
 *
 * 职责（仅遥测，不拦截）：
 *   - 记录每次请求的基本信息（响应时间、状态码、内存峰值）
 *   - 统计慢请求并写入慢日志
 *   - 收集异常请求信息供安全分析（仅记录，不封禁）
 *   - 供宝塔 WAF 面板展示流量趋势
 *
 * 安装方式：
 *   TP6/TP8: 将类名加入 app/middleware.php 全局中间件数组
 *   示例：\Dabashan\BtThinkphpWaf\DbswafMonitor::class
 */
class DbswafMonitor
{
    private string $wafDir = '/www/server/dbswaf';

    private int $slowThreshold = 2000;

    private bool $accessLogEnable = false;

    private float $startTime = 0.0;

    // TP6 中间件入口
    public function handle($request, \Closure $next)
    {
        $this->startTime = microtime(true);
        $this->loadMonitorConfig();

        $response = $next($request);
        $this->record($request, $response);

        return $response;
    }

    private function record($request, $response): void
    {
        try {
            $endTime    = microtime(true);
            $duration   = (int)(($endTime - $this->startTime) * 1000);
            $memPeak    = memory_get_peak_usage(true);
            $statusCode = $this->getStatusCode($response);
            $ip         = $this->getClientIp();
            $method     = $_SERVER['REQUEST_METHOD'] ?? 'GET';
            $uri        = $this->getUri($request);
            $ua         = $_SERVER['HTTP_USER_AGENT'] ?? '-';

            $this->updateStats($statusCode, $duration);

            if ($duration >= $this->slowThreshold) {
                $this->writeSlowLog($ip, $method, $uri, $statusCode, $duration, $memPeak);
            }

            if ($this->accessLogEnable) {
                $this->writeAccessLog($ip, $method, $uri, $statusCode, $duration, $memPeak, $ua);
            }

            if ($statusCode >= 400) {
                $this->writeErrorLog($ip, $method, $uri, $statusCode, $duration, $ua);
            }
        } catch (\Throwable $e) {
            // 监控失败不影响业务
        }
    }

    private function updateStats(int $statusCode, int $duration): void
    {
        $statsDir = $this->wafDir . '/stats';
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

        $parts[0] = (int)$parts[0] + 1;

        if ($statusCode >= 500) {
            $parts[4] = (int)$parts[4] + 1;
        } elseif ($statusCode >= 400) {
            $parts[3] = (int)$parts[3] + 1;
        } elseif ($statusCode >= 300) {
            $parts[2] = (int)$parts[2] + 1;
        } else {
            $parts[1] = (int)$parts[1] + 1;
        }

        $parts[5] = (int)$parts[5] + $duration;

        ftruncate($fp, 0);
        rewind($fp);
        fwrite($fp, implode('|', $parts));

        flock($fp, LOCK_UN);
        fclose($fp);
    }

    private function writeSlowLog(
        string $ip,
        string $method,
        string $uri,
        int    $statusCode,
        int    $duration,
        int    $memPeak
    ): void {
        $logDir = $this->wafDir . '/logs';
        if (!is_dir($logDir)) {
            @mkdir($logDir, 0755, true);
        }

        $logFile = $logDir . '/slow_' . date('Ymd') . '.log';
        $record  = json_encode([
            'time'     => date('Y-m-d H:i:s'),
            'ip'       => $ip,
            'method'   => $method,
            'uri'      => $uri,
            'status'   => $statusCode,
            'duration' => $duration . 'ms',
            'mem_peak' => $this->formatBytes($memPeak),
            'source'   => 'thinkphp-monitor',
        ], JSON_UNESCAPED_UNICODE);

        file_put_contents($logFile, $record . "\n", FILE_APPEND | LOCK_EX);
    }

    private function writeAccessLog(
        string $ip,
        string $method,
        string $uri,
        int    $statusCode,
        int    $duration,
        int    $memPeak,
        string $ua
    ): void {
        $logDir = $this->wafDir . '/logs';
        if (!is_dir($logDir)) {
            @mkdir($logDir, 0755, true);
        }

        $logFile = $logDir . '/access_tp_' . date('Ymd') . '.log';
        $qs      = $_SERVER['QUERY_STRING'] ?? '';
        $fullUri = $qs ? "{$uri}?{$qs}" : $uri;
        $time    = date('[d/M/Y:H:i:s O]');
        $record  = sprintf(
            '%s - - %s "%s %s HTTP/1.1" %d - %dms "%s"' . "\n",
            $ip,
            $time,
            $method,
            $fullUri,
            $statusCode,
            $duration,
            addslashes($ua)
        );

        file_put_contents($logFile, $record, FILE_APPEND | LOCK_EX);
    }

    private function writeErrorLog(
        string $ip,
        string $method,
        string $uri,
        int    $statusCode,
        int    $duration,
        string $ua
    ): void {
        $logDir = $this->wafDir . '/logs';
        if (!is_dir($logDir)) {
            @mkdir($logDir, 0755, true);
        }

        $logFile = $logDir . '/error_tp_' . date('Ymd') . '.log';
        $record  = json_encode([
            'time'     => date('Y-m-d H:i:s'),
            'ip'       => $ip,
            'method'   => $method,
            'uri'      => $uri,
            'status'   => $statusCode,
            'duration' => $duration . 'ms',
            'ua'       => $ua,
            'source'   => 'thinkphp-monitor',
        ], JSON_UNESCAPED_UNICODE);

        file_put_contents($logFile, $record . "\n", FILE_APPEND | LOCK_EX);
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

    private function getClientIp(): string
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

    private function formatBytes(int $bytes): string
    {
        if ($bytes >= 1048576) {
            return round($bytes / 1048576, 2) . 'MB';
        }
        if ($bytes >= 1024) {
            return round($bytes / 1024, 2) . 'KB';
        }
        return $bytes . 'B';
    }

    private function loadMonitorConfig(): void
    {
        $projectConfig = dirname(__DIR__) . '/config/dbswaf.php';
        if (file_exists($projectConfig)) {
            $cfg = @include $projectConfig;
            if (is_array($cfg)) {
                $this->slowThreshold   = (int)($cfg['monitor_slow_threshold'] ?? 2000);
                $this->accessLogEnable = (bool)($cfg['monitor_access_log'] ?? false);
                if (!empty($cfg['waf_dir'])) {
                    $this->wafDir = $cfg['waf_dir'];
                }
            }
        }
    }
}
