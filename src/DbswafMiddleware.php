<?php
declare(strict_types=1);

namespace Dabashan\BtThinkphpWaf;

/**
 * DbswafMiddleware - WAF 防护中间件
 * 兼容 ThinkPHP 5.x 和 6.x
 *
 * 安装方式：
 *   TP5: 将类名加入 application/http.php 的 $middleware 数组
 *   TP6: 将类名加入 app/middleware.php 数组
 *
 * 功能：
 *   1. 静态资源快速放行（零开销）
 *   2. IP 黑白名单检查
 *   3. CC 攻击频率限制（基于文件计数器）
 *   4. 恶意请求特征检测（URL / 参数 / UA）
 *   5. 攻击事件上报给宝塔 WAF 面板
 */
class DbswafMiddleware
{
    private string $wafDir = '/www/server/btwaf';

    private array $config = [];

    private array $staticExts = [
        'jpg', 'jpeg', 'png', 'gif', 'bmp', 'webp', 'svg', 'ico',
        'css', 'js', 'woff', 'woff2', 'ttf', 'eot', 'otf',
        'mp4', 'mp3', 'avi', 'mov', 'pdf', 'zip',
    ];

    // TP6 中间件入口
    public function handle($request, \Closure $next)
    {
        $result = $this->inspect($request);
        if ($result !== true) {
            return $this->buildBlockResponse($result);
        }

        return $next($request);
    }

    private function inspect($request): bool|array
    {
        if (empty($this->config)) {
            $this->loadConfig();
        }

        if (empty($this->config['enable'])) {
            return true;
        }

        $ip  = $this->getClientIp($request);
        $uri = $this->getUri($request);
        $ua  = $this->getUserAgent($request);

        // 1. IP 白名单
        if ($this->inWhiteIpList($ip)) {
            return true;
        }

        // 2. 静态资源放行
        if ($this->isStaticResource($uri)) {
            return true;
        }

        // 3. IP 黑名单
        if ($this->inBlackIpList($ip)) {
            $this->reportAttack($ip, $uri, 'blackip', 'IP黑名单');
            return ['reason' => 'blackip', 'ip' => $ip];
        }

        // 4. CC 频率限制
        if (!empty($this->config['cc_enable'])) {
            $ccResult = $this->checkCC($ip, $uri);
            if ($ccResult !== true) {
                $this->reportAttack($ip, $uri, 'cc', 'CC攻击');
                return ['reason' => 'cc', 'ip' => $ip];
            }
        }

        // 5. URL 白名单
        if ($this->inWhiteUrlList($uri)) {
            return true;
        }

        // 6. URL 规则检测
        if (!empty($this->config['url_enable'])) {
            $urlResult = $this->checkUrl($uri);
            if ($urlResult !== true) {
                $this->reportAttack($ip, $uri, 'url', $urlResult);
                return ['reason' => 'url', 'ip' => $ip, 'detail' => $urlResult];
            }
        }

        // 7. ThinkPHP 专项规则检测
        if (!empty($this->config['thinkphp_enable'])) {
            $tpResult = $this->checkThinkPHP($request, $uri);
            if ($tpResult !== true) {
                $this->reportAttack($ip, $uri, 'thinkphp', $tpResult);
                return ['reason' => 'thinkphp', 'ip' => $ip, 'detail' => $tpResult];
            }
        }

        // 8. User-Agent 检测
        if (!empty($this->config['ua_enable'])) {
            $uaResult = $this->checkUserAgent($ua);
            if ($uaResult !== true) {
                $this->reportAttack($ip, $uri, 'ua', 'UA恶意特征');
                return ['reason' => 'ua', 'ip' => $ip];
            }
        }

        // 9. POST 数据检测
        if (!empty($this->config['post_enable']) && $this->isPost($request)) {
            $postResult = $this->checkPost($request);
            if ($postResult !== true) {
                $this->reportAttack($ip, $uri, 'post', $postResult);
                return ['reason' => 'post', 'ip' => $ip, 'detail' => $postResult];
            }
        }

        return true;
    }

    // CC 攻击频率检测（基于文件锁，无需 Redis）
    private function checkCC(string $ip, string $uri): bool
    {
        $ccDir   = $this->wafDir . '/cc_data';
        $limit   = (int)($this->config['cc_limit'] ?? 100);
        $window  = (int)($this->config['cc_window'] ?? 60);
        $banTime = (int)($this->config['cc_ban_time'] ?? 600);

        if (!is_dir($ccDir)) {
            @mkdir($ccDir, 0755, true);
        }

        $ipHash   = md5($ip);
        $dataFile = "{$ccDir}/{$ipHash}.dat";
        $banFile  = "{$ccDir}/{$ipHash}.ban";

        if (file_exists($banFile)) {
            $banExpire = (int)file_get_contents($banFile);
            if (time() < $banExpire) {
                return false;
            }
            @unlink($banFile);
        }

        $fp = @fopen($dataFile, 'c+');
        if (!$fp) {
            return true;
        }

        flock($fp, LOCK_EX);

        $content   = fread($fp, 128);
        $parts     = explode('|', trim($content));
        $count     = isset($parts[0]) ? (int)$parts[0] : 0;
        $startTime = isset($parts[1]) ? (int)$parts[1] : time();

        if (time() - $startTime >= $window) {
            $count     = 1;
            $startTime = time();
        } else {
            $count++;
        }

        ftruncate($fp, 0);
        rewind($fp);
        fwrite($fp, "{$count}|{$startTime}");

        flock($fp, LOCK_UN);
        fclose($fp);

        if ($count > $limit) {
            file_put_contents($banFile, (string)(time() + $banTime));
            return false;
        }

        return true;
    }

    private function checkUrl(string $uri): bool|string
    {
        $ruleFiles = [
            $this->wafDir . '/rules/url.rule',
            $this->wafDir . '/rules/thinkphp.rule',
        ];

        foreach ($ruleFiles as $ruleFile) {
            $result = $this->matchRuleFile($ruleFile, $uri);
            if ($result !== true) {
                return $result;
            }
        }

        return true;
    }

    private function checkThinkPHP($request, string $uri): bool|string
    {
        $ruleFile = $this->wafDir . '/rules/thinkphp.rule';
        $fullUrl  = $uri . '?' . $this->getQueryString($request);
        $result   = $this->matchRuleFile($ruleFile, $fullUrl);
        if ($result !== true) {
            return $result;
        }

        $qs = $this->getQueryString($request);
        if (!empty($qs)) {
            $result = $this->matchRuleFile($ruleFile, urldecode($qs));
            if ($result !== true) {
                return $result;
            }
        }

        return true;
    }

    private function checkPost($request): bool|string
    {
        $ruleFile = $this->wafDir . '/rules/post.rule';
        $body     = $this->getRawBody($request);

        if (empty($body)) {
            return true;
        }

        return $this->matchRuleFile($ruleFile, $body);
    }

    private function checkUserAgent(string $ua): bool|string
    {
        $ruleFile = $this->wafDir . '/rules/useragent.rule';
        return $this->matchRuleFile($ruleFile, $ua);
    }

    private function matchRuleFile(string $ruleFile, string $subject): bool|string
    {
        if (!file_exists($ruleFile)) {
            return true;
        }

        $lines = file($ruleFile, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
        if ($lines === false) {
            return true;
        }

        foreach ($lines as $line) {
            $line = trim($line);
            if (empty($line) || $line[0] === '#') {
                continue;
            }
            if (@preg_match('@' . $line . '@i', $subject)) {
                return $line;
            }
        }

        return true;
    }

    private function inWhiteIpList(string $ip): bool
    {
        // 先检查配置文件中的白名单
        $whiteIps = $this->config['white_ips'] ?? [];
        if (in_array($ip, $whiteIps, true)) {
            return true;
        }

        return $this->checkIpFile($ip, $this->wafDir . '/rules/whiteip.rule');
    }

    private function inBlackIpList(string $ip): bool
    {
        return $this->checkIpFile($ip, $this->wafDir . '/rules/blackip.rule');
    }

    private function inWhiteUrlList(string $uri): bool
    {
        // 先检查配置文件中的白名单
        $whiteUrls = $this->config['white_urls'] ?? [];
        foreach ($whiteUrls as $pattern) {
            if (@preg_match('@' . $pattern . '@i', $uri)) {
                return true;
            }
        }

        $result = $this->matchRuleFile($this->wafDir . '/rules/whiteurl.rule', $uri);
        return $result !== true;
    }

    private function checkIpFile(string $ip, string $file): bool
    {
        if (!file_exists($file)) {
            return false;
        }

        $lines = file($file, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
        if ($lines === false) {
            return false;
        }

        foreach ($lines as $line) {
            $line = trim($line);
            if (empty($line) || $line[0] === '#') {
                continue;
            }
            if ($line === $ip || $this->ipInCidr($ip, $line)) {
                return true;
            }
        }

        return false;
    }

    private function ipInCidr(string $ip, string $cidr): bool
    {
        if (!str_contains($cidr, '/')) {
            return false;
        }
        [$subnet, $bits] = explode('/', $cidr, 2);
        if (!filter_var($subnet, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
            return false;
        }
        $ipLong     = ip2long($ip);
        $subnetLong = ip2long($subnet);
        $mask       = -1 << (32 - (int)$bits);
        return ($ipLong & $mask) === ($subnetLong & $mask);
    }

    private function reportAttack(string $ip, string $uri, string $type, string $detail): void
    {
        try {
            $logDir = $this->wafDir . '/logs';
            if (!is_dir($logDir)) {
                @mkdir($logDir, 0755, true);
            }

            $logFile = $logDir . '/attack_' . date('Ymd') . '.log';
            $ua      = $_SERVER['HTTP_USER_AGENT'] ?? '-';
            $method  = $_SERVER['REQUEST_METHOD'] ?? 'GET';

            $record = json_encode([
                'time'   => date('Y-m-d H:i:s'),
                'ip'     => $ip,
                'method' => $method,
                'uri'    => $uri,
                'type'   => $type,
                'detail' => $detail,
                'ua'     => $ua,
                'source' => 'thinkphp-middleware',
            ], JSON_UNESCAPED_UNICODE);

            file_put_contents($logFile, $record . "\n", FILE_APPEND | LOCK_EX);
        } catch (\Throwable $e) {
            // 日志写入失败不影响主流程
        }
    }

    private function buildBlockResponse(array $blockInfo): never
    {
        $reason = $blockInfo['reason'] ?? 'blocked';

        http_response_code(403);
        header('Content-Type: text/html; charset=utf-8');
        header('X-WAF-Block: dbswaf');

        $messages = [
            'blackip'  => '您的 IP 已被列入黑名单',
            'cc'       => '请求过于频繁，请稍后再试',
            'url'      => '请求包含非法字符',
            'post'     => '请求数据包含非法内容',
            'ua'       => '浏览器标识异常',
            'thinkphp' => '检测到攻击特征，请求已拦截',
        ];

        $msg = $messages[$reason] ?? '请求被安全策略拦截';

        echo <<<HTML
        <!DOCTYPE html>
        <html lang="zh-CN">
        <head><meta charset="utf-8"><title>访问被拒绝</title></head>
        <body style="font-family:sans-serif;text-align:center;padding:60px;">
            <h2>403 - 访问被拒绝</h2>
            <p>{$msg}</p>
            <small>Powered by 大巴山宝塔WAF</small>
        </body>
        </html>
        HTML;

        exit(0);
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

    private function getQueryString($request): string
    {
        if (is_object($request) && method_exists($request, 'query')) {
            $query = $request->query();
            return is_array($query) ? http_build_query($query) : (string)$query;
        }
        return $_SERVER['QUERY_STRING'] ?? '';
    }

    private function getUserAgent($request): string
    {
        if (is_object($request) && method_exists($request, 'header')) {
            return (string)$request->header('user-agent', '');
        }
        return $_SERVER['HTTP_USER_AGENT'] ?? '';
    }

    private function isPost($request): bool
    {
        if (is_object($request) && method_exists($request, 'isPost')) {
            return $request->isPost();
        }
        return ($_SERVER['REQUEST_METHOD'] ?? 'GET') === 'POST';
    }

    private function getRawBody($request): string
    {
        if (is_object($request) && method_exists($request, 'getContent')) {
            return (string)$request->getContent();
        }
        return file_get_contents('php://input') ?: '';
    }

    private function isStaticResource(string $uri): bool
    {
        $ext = strtolower(pathinfo($uri, PATHINFO_EXTENSION));
        return in_array($ext, $this->staticExts, true);
    }

    private function loadConfig(): void
    {
        $defaults = [
            'enable'          => true,
            'cc_enable'       => true,
            'cc_limit'        => 100,
            'cc_window'       => 60,
            'cc_ban_time'     => 600,
            'url_enable'      => true,
            'post_enable'     => true,
            'ua_enable'       => true,
            'thinkphp_enable' => true,
            'white_ips'       => [],
            'white_urls'      => [],
        ];

        // 读取宝塔 WAF 全局配置
        $globalConfig = $this->wafDir . '/config.json';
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

        $this->config = $defaults;
    }
}
