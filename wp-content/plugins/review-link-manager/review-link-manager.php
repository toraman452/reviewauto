<?php
/*
Plugin Name: Review Link Manager
Description: IDごとの個別リンク作成・ON/OFF・アクセス記録表示
Version: 0.1.0
Author: OpenClaw
*/

if (!defined('ABSPATH')) exit;

class ReviewLinkManager {
    private $table;

    public function __construct() {
        global $wpdb;
        $this->table = $wpdb->prefix . 'review_links';

        register_activation_hook(__FILE__, [$this, 'activate']);
        add_action('admin_menu', [$this, 'admin_menu']);
        add_action('admin_post_rlm_create', [$this, 'handle_create']);
        add_action('admin_post_rlm_toggle', [$this, 'handle_toggle']);

        add_action('init', [$this, 'add_rewrite']);
        add_filter('query_vars', function($vars){ $vars[] = 'rlm_id'; return $vars; });
        add_action('template_redirect', [$this, 'handle_route']);
        add_action('rest_api_init', [$this, 'register_rest']);
    }

    public function activate() {
        global $wpdb;
        require_once ABSPATH . 'wp-admin/includes/REF_DOMAIN';
        $charset = $wpdb->get_charset_collate();
        $sql = "CREATE TABLE {$this->table} (
            id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
            link_id VARCHAR(100) NOT NULL UNIQUE,
            name VARCHAR(255) NOT NULL,
            status TINYINT(1) NOT NULL DEFAULT 1,
            path VARCHAR(255) NOT NULL,
            access_count INT UNSIGNED NOT NULL DEFAULT 0,
            last_access_at DATETIME NULL,
            last_ip VARCHAR(64) NULL,
            last_isp VARCHAR(255) NULL,
            last_country VARCHAR(16) NULL,
            last_lat VARCHAR(64) NULL,
            last_lon VARCHAR(64) NULL,
            last_addr TEXT NULL,
            created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
        ) $charset;";
        dbDelta($sql);
        $this->add_rewrite();
        flush_rewrite_rules();
    }

    public function add_rewrite() {
        add_rewrite_rule('^r/([^/]+)/?$', 'REF_DOMAIN?rlm_id=$matches[1]', 'top');
    }

    public function admin_menu() {
        add_menu_page('Review Links', 'Review Links', 'manage_options', 'review-links', [$this, 'admin_page'], 'dashicons-admin-links', 27);
    }

    private function infer_isp($host) {
        $host = strtolower((string)$host);
        if (strpos($host, 'REF_DOMAIN') !== false) return 'DOCOMO';
        if (strpos($host, 'REF_DOMAIN') !== false) return 'au';
        if (strpos($host, 'softbank') !== false || strpos($host, 'REF_DOMAIN') !== false) return 'SoftBank';
        return '不明';
    }

    private function client_ip() {
        foreach (['HTTP_CF_CONNECTING_IP','HTTP_X_FORWARDED_FOR','REMOTE_ADDR'] as $k) {
            if (!empty($_SERVER[$k])) {
                $v = explode(',', $_SERVER[$k])[0];
                return trim($v);
            }
        }
        return '-';
    }

    public function register_rest() {
        register_rest_route('rlm/v1', '/geo', [
            'methods' => 'GET',
            'permission_callback' => '__return_true',
            'callback' => [$this, 'rest_geo'],
        ]);
    }

    public function rest_geo($request) {
        global $wpdb;
        $rid = sanitize_text_field($request->get_param('rid'));
        if (!$rid) return ['ok' => false, 'error' => 'rid required'];

        $lat = sanitize_text_field($request->get_param('lat') ?? '');
        $lon = sanitize_text_field($request->get_param('lon') ?? '');
        $addr = sanitize_text_field($request->get_param('addr') ?? '');

        $wpdb->query($wpdb->prepare(
            "UPDATE {$this->table} SET last_lat=%s, last_lon=%s, last_addr=%s WHERE link_id=%s",
            $lat, $lon, $addr, $rid
        ));

        return ['ok' => true];
    }

    public function handle_route() {
        $link_id = get_query_var('rlm_id');
        if (!$link_id) return;

        global $wpdb;
        $row = $wpdb->get_row($wpdb->prepare("SELECT * FROM {$this->table} WHERE link_id=%s", sanitize_text_field($link_id)));

        if (!$row || intval($row->status) !== 1) {
            status_header(404);
            wp_die('404 Not Found');
        }

        $ip = $this->client_ip();
        $host = @gethostbyaddr($ip);
        $isp = $this->infer_isp($host ?: '');
        $country = !empty($_SERVER['HTTP_CF_IPCOUNTRY']) ? sanitize_text_field($_SERVER['HTTP_CF_IPCOUNTRY']) : '-';

        $wpdb->query($wpdb->prepare(
            "UPDATE {$this->table}
             SET access_count = access_count + 1,
                 last_access_at = NOW(),
                 last_ip = %s,
                 last_isp = %s,
                 last_country = %s
             WHERE id = %d",
            $ip, $isp, $country, $row->id
        ));

        $target = '/' . ltrim($row->path, '/');
        $url = home_url($target);
        $sep = (strpos($url, '?') === false) ? '?' : '&';
        $url .= $sep . 'rid=' . rawurlencode($row->link_id);
        wp_safe_redirect($url);
        exit;
    }

    public function handle_create() {
        if (!current_user_can('manage_options')) wp_die('forbidden');
        check_admin_referer('rlm_create');
        global $wpdb;

        $link_id = sanitize_title($_POST['link_id'] ?? '');
        $name = sanitize_text_field($_POST['name'] ?? '');
        $path = sanitize_text_field($_POST['path'] ?? '');

        if (!$link_id || !$name || !$path) {
            wp_redirect(admin_url('REF_DOMAIN?page=review-links&err=1'));
            exit;
        }

        $wpdb->insert($this->table, [
            'link_id' => $link_id,
            'name' => $name,
            'path' => $path,
            'status' => 1,
        ]);

        wp_redirect(admin_url('REF_DOMAIN?page=review-links&ok=1'));
        exit;
    }

    public function handle_toggle() {
        if (!current_user_can('manage_options')) wp_die('forbidden');
        check_admin_referer('rlm_toggle');
        global $wpdb;
        $id = intval($_POST['id'] ?? 0);
        $to = intval($_POST['to'] ?? 0) ? 1 : 0;
        $wpdb->update($this->table, ['status' => $to], ['id' => $id]);
        wp_redirect(admin_url('REF_DOMAIN?page=review-links'));
        exit;
    }

    public function admin_page() {
        global $wpdb;
        $rows = $wpdb->get_results("SELECT * FROM {$this->table} ORDER BY id DESC");
        $base = 'REF_URL';
        ?>
        <div class="wrap">
            <h1>Review Links Manager</h1>
            <p>ID / name で個別リンクを作成し、ON/OFFを切り替えできます。</p>

            <h2>新規作成</h2>
            <form method="post" action="<?php echo esc_url(admin_url('REF_DOMAIN')); ?>">
                <?php wp_nonce_field('rlm_create'); ?>
                <input type="hidden" name="action" value="rlm_create" />
                <table class="form-table">
                    <tr><th>ID</th><td><input name="link_id" required placeholder="jd001" /></td></tr>
                    <tr><th>name</th><td><input name="name" required placeholder="JD" /></td></tr>
                    <tr><th>遷移先path</th><td><input name="path" required placeholder="REF_DOMAIN" /> <small>例: review用ページpath</small></td></tr>
                </table>
                <p><button class="button button-primary">作成</button></p>
            </form>

            <h2>一覧</h2>
            <table class="widefat striped">
                <thead><tr>
                    <th>Status</th><th>ID</th><th>name</th><th>URL</th><th>日時</th><th>IP</th><th>ISP</th><th>件数</th><th>国</th><th>緯度</th><th>経度</th><th>住所</th>
                </tr></thead>
                <tbody>
                <?php foreach($rows as $r): ?>
                    <tr>
                        <td>
                            <form method="post" action="<?php echo esc_url(admin_url('REF_DOMAIN')); ?>">
                                <?php wp_nonce_field('rlm_toggle'); ?>
                                <input type="hidden" name="action" value="rlm_toggle" />
                                <input type="hidden" name="id" value="<?php echo intval($r->id); ?>" />
                                <input type="hidden" name="to" value="<?php echo intval($r->status) ? 0 : 1; ?>" />
                                <button class="button <?php echo intval($r->status)?'button-primary':''; ?>">
                                    <?php echo intval($r->status)?'ON':'OFF'; ?>
                                </button>
                            </form>
                        </td>
                        <td><?php echo esc_html($r->link_id); ?></td>
                        <td><?php echo esc_html($r->name); ?></td>
                        <td><a href="<?php echo esc_url($base . $r->link_id); ?>" target="_blank"><?php echo esc_html($base . $r->link_id); ?></a></td>
                        <td><?php echo esc_html($r->last_access_at ?: '-'); ?></td>
                        <td><?php echo esc_html($r->last_ip ?: '-'); ?></td>
                        <td><?php echo esc_html($r->last_isp ?: '-'); ?></td>
                        <td><?php echo intval($r->access_count); ?></td>
                        <td><?php echo esc_html($r->last_country ?: '-'); ?></td>
                        <td><?php echo esc_html($r->last_lat ?: '-'); ?></td>
                        <td><?php echo esc_html($r->last_lon ?: '-'); ?></td>
                        <td><?php echo esc_html($r->last_addr ?: '-'); ?></td>
                    </tr>
                <?php endforeach; ?>
                </tbody>
            </table>
        </div>
        <?php
    }
}

new ReviewLinkManager();
