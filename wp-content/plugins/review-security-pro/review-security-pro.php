<?php
/*
Plugin Name: Review Security Pro
Description: フォーム防御・IP管理・ASN検知・広告トラッキング統合版
Version: 1.0
Author: Review
*/

if (!defined('ABSPATH')) exit;

/* =====================================
   基本設定
===================================== */

define('RSP_GEOIP_PATH', '/etc/nginx/geoip/REF_DOMAIN');

/* =====================================
   ブラックリスト管理
===================================== */

function rsp_get_blacklist() {
    return get_option('rsp_ip_blacklist', []);
}

function rsp_save_blacklist($list) {
    update_option('rsp_ip_blacklist', $list);
}

function rsp_shorten_email($email) {
    if (strlen($email) <= 15) return $email;
    return substr($email, 0, 12) . '...';
}

/* =====================================
   送信回数制限（3回/3分）
===================================== */

function rsp_rate_limit($ip) {
    $key = 'rsp_limit_' . md5($ip);
    $count = get_transient($key);

    if ($count && $count >= 3) {
        return true;
    }

    set_transient($key, ($count ? $count : 0) + 1, 180);
    return false;
}

add_action('init', function() {

    if (php_sapi_name() === 'cli') return;

    if (session_status() === PHP_SESSION_NONE && !headers_sent()) {
        session_start();
    }

}, 1);

add_action('template_redirect', function() {

    if (is_page_template('REF_DOMAIN')) {

        $_SESSION['rsp_lp_token'] = wp_generate_password(12, false);
        $_SESSION['rsp_lp_time']  = time();
        $_SESSION['rsp_lp_ip']    = $_SERVER['REMOTE_ADDR'];

        // ★ これを追加
        $_SESSION['rsp_start_time'] = time();
    }

});

/* =====================================
   LP判定 + ブラック判定（止めない版）
===================================== */

add_filter('wpcf7_spam', function ($spam) {

    global $rsp_flags;

    $rsp_flags = [
        'lp_bypass'   => false,
        'blacklist'   => false,
        'rate_limit'  => false,
        'asn_block'   => false,
        'too_fast'    => false,
        'rest_direct' => false,
        'no_language' => false,
        'js_invalid'  => false,
        'invalid_zip' => false,
    ];

    $ip = $_SERVER['REMOTE_ADDR'] ?? '';
    if (!$ip) return false;

    // ★ 正しいフォーム取得方法
    $submission = WPCF7_Submission::get_instance();

    if (!$submission) return false;

    $contact_form = $submission->get_contact_form();
    $form_id = (int) $contact_form->id();

    if ($form_id === 112) {


        if (
            empty($_SESSION['rsp_lp_token'] ?? null) ||
            empty($_SESSION['rsp_lp_time'] ?? null) ||
            time() - ($_SESSION['rsp_lp_time'] ?? 0) > 300 ||
            empty($_SESSION['rsp_lp_ip'] ?? null) ||
            ($_SESSION['rsp_lp_ip'] ?? '') !== $ip
        ) {
            $rsp_flags['lp_bypass'] = true;
        }

        if (
            empty($_SESSION['rsp_start_time'] ?? null) ||
            time() - ($_SESSION['rsp_start_time'] ?? 0) < 3
        ) {
            $rsp_flags['too_fast'] = true;
        }

        if (
            empty($_POST['rsp_js_token'] ?? null) ||
            !wp_verify_nonce($_POST['rsp_js_token'], 'rsp_lp_nonce')
        ) {
            $rsp_flags['js_invalid'] = true;
        }

        }

    // 安全なREST判定
    $request_uri = $_SERVER['REQUEST_URI'] ?? '';

    if (
        is_string($request_uri) &&
        strpos($request_uri, 'wp-json') !== false &&
        empty($_SERVER['HTTP_REFERER'] ?? '')
    ) {
        $rsp_flags['rest_direct'] = true;
    }

    if (empty($_SERVER['HTTP_ACCEPT_LANGUAGE'] ?? '')) {
        $rsp_flags['no_language'] = true;
    }

    if (rsp_rate_limit($ip)) {
        $rsp_flags['rate_limit'] = true;
    }

    if (in_array($ip, rsp_get_blacklist(), true)) {
        $rsp_flags['blacklist'] = true;
    }

    return false;

}, 10, 2);

/* =====================================
   郵便番号存在チェック
===================================== */

add_filter('wpcf7_validate_text*', function($result, $tag) {

    if ($tag->name !== 'your-zip') return $result;

    global $rsp_flags;

    // ★ 未定義対策
    if (!isset($rsp_flags) || !is_array($rsp_flags)) {
        $rsp_flags = [];
    }

    $zip = preg_replace('/[^0-9]/', '', $_POST['your-zip'] ?? '');

    if (strlen($zip) !== 7) {
        $rsp_flags['invalid_zip'] = true;
        return $result;
    }

    $res = wp_remote_get(
        "REF_URL" . $zip,
        ['timeout' => 3]
    );

    if (!is_wp_error($res)) {
        $body = json_decode(wp_remote_retrieve_body($res), true);
        if (isset($body['results']) && empty($body['results'])) {
            $rsp_flags['invalid_zip'] = true;
        }
    }

    return $result;

}, 20, 2);

/* =====================================
   統合：振り分け + スコア + ログ保存
===================================== */

add_filter('wpcf7_mail_components', function ($components, $contact_form) {

    global $rsp_flags, $wpdb;

    $ip  = $_SERVER['REMOTE_ADDR'] ?? '';
    $src = $_GET['src'] ?? 'direct';
    $message = $_POST['your-message'] ?? '';
    $score = 0;

    /* =========================
       広告スコア計算
    ========================== */

    if ($src !== 'direct') $score++;
    if (strlen($message) < 15) $score++;

    /* =========================
       セキュリティフラグ加点
    ========================== */

    $is_suspicious = false;

    if (!empty($rsp_flags)) {

        if ($rsp_flags['lp_bypass']) {
            $score += 2;
            $is_suspicious = true;
        }

        if ($rsp_flags['blacklist']) {
            $score += 3;
            $is_suspicious = true;
        }

        if ($rsp_flags['rate_limit']) {
            $score += 1;
            $is_suspicious = true;
        }

        if ($rsp_flags['asn_block']) {
            $score += 2;
            $is_suspicious = true;
        }
        if ($rsp_flags['too_fast']) {
            $score += 2;
            $is_suspicious = true;
        }
        if ($rsp_flags['rest_direct']) {
            $score += 3;
            $is_suspicious = true;
        }
        if ($rsp_flags['no_language']) {
            $score += 1;
            $is_suspicious = true;
        }
        if ($rsp_flags['js_invalid']) {
            $score += 3;
            $is_suspicious = true;
        }
        if (!empty($rsp_flags['invalid_zip'])) {
            $score += 1;
            $is_suspicious = true;
        }
    }

/* =========================
   メール振り分け（管理者のみ）
========================= */

      $mail_props = $contact_form->prop('mail');

       if ($mail_props && isset($mail_props['recipient'])) {

    // 管理者メールだけ処理
       if ($mail_props['recipient'] === get_option('admin_email')) {

       if ($is_suspicious || $score >= 3) {

            $components['recipient'] = 'spam@REF_DOMAIN';
            $components['subject'] = '[要確認] ' . $components['subject'];

        }

        }

     }

    /* =========================
       ログ保存
    ========================== */

    $table = $wpdb->base_prefix . 'form_submission_logs';

    if ($wpdb->get_var("SHOW TABLES LIKE '{$table}'") == $table) {

    $name  = sanitize_text_field($_POST['your-name'] ?? '');
    $email = sanitize_email($_POST['your-email'] ?? '');

       $wpdb->insert(
         $table,
         array(
         'ip_address' => $ip,
         'user_agent' => $_SERVER['HTTP_USER_AGENT'] ?? '',
         'referrer'   => $_SERVER['HTTP_REFERER'] ?? '',
         'source'     => $src,
         'risk_score' => $score,
         'memo'       => $name . ' / ' . $email,
         'created_at' => current_time('mysql'),
    ),
            array('%s','%s','%s','%s','%d','%s','%s')
        );
    }

    /* =========================
       メール本文に解析情報追記
    ========================== */

    $components['body'] .= "\n\n--- 自動分析 ---";
    $components['body'] .= "\nIP: {$ip}";
    $components['body'] .= "\n流入元: {$src}";
    $components['body'] .= "\n危険スコア: {$score}";

    if (!empty($rsp_flags)) {
        $components['body'] .= "\nLP未経由: " . ($rsp_flags['lp_bypass'] ? 'YES' : 'NO');
        $components['body'] .= "\nブラックリスト: " . ($rsp_flags['blacklist'] ? 'YES' : 'NO');
        $components['body'] .= "\n回数超過: " . ($rsp_flags['rate_limit'] ? 'YES' : 'NO');
        $components['body'] .= "\nASN検知: " . ($rsp_flags['asn_block'] ? 'YES' : 'NO');
    }

    return $components;

}, 20, 2);




/* =====================================
   管理画面
===================================== */

add_action('admin_menu', function() {
    add_menu_page(
        'Security Pro',
        'Security Pro',
        'manage_options',
        'rsp-security',
        'rsp_admin_page'
    );

    add_submenu_page(
     'rsp-security',
     'フォーム送信ログ',
     'フォームログ',
     'manage_options',
     'rsp-form-logs',
     'rsp_render_form_logs'
    );

    add_submenu_page(
    'rsp-security',
    'ブラックリスト',
    'ブラックリスト',
    'manage_options',
    'rsp-blacklist',
    'rsp_render_blacklist_page'
);

    add_submenu_page(
    null,
    'フォーム詳細',
    'フォーム詳細',
    'manage_options',
    'rsp-form-detail',
    'rsp_render_form_detail'
);

});

function rsp_admin_page() {

    if (isset($_POST['new_ip'])) {
        $list = rsp_get_blacklist();
        $list[] = sanitize_text_field($_POST['new_ip']);
        rsp_save_blacklist(array_unique($list));
        echo "<div class='updated'><p>IP追加しました</p></div>";
    }

    $list = rsp_get_blacklist();

    echo "<div class='wrap'><h1>Review Security Pro</h1>";
    echo "<h2>IPブラックリスト</h2>";
    echo "<form method='post'>";
    echo "<input type='text' name='new_ip' placeholder='IPアドレス'>";
    echo "<button class='button button-primary'>追加</button>";
    echo "</form><hr>";

    echo "<ul>";
    foreach ($list as $ip) {
        echo "<li>{$ip}</li>";
    }
    echo "</ul></div>";
}
register_activation_hook(__FILE__, 'rsp_create_form_table');

function rsp_create_form_table() {
    global $wpdb;

    $table = $wpdb->base_prefix . 'form_submission_logs';
    $charset = $wpdb->get_charset_collate();

    $sql = "CREATE TABLE IF NOT EXISTS {$table} (
        id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
        ip_address VARCHAR(100) NOT NULL,
        user_agent TEXT NULL,
        referrer TEXT NULL,
        source VARCHAR(255) NULL,
        risk_score INT DEFAULT 0,
        memo TEXT NULL,
        created_at DATETIME NOT NULL,
        PRIMARY KEY (id),
        KEY ip_address (ip_address)
    ) {$charset};";

    require_once ABSPATH . 'wp-admin/includes/REF_DOMAIN';
    dbDelta($sql);
}

function rsp_render_form_logs() {

    global $wpdb;
    $table = $wpdb->base_prefix . 'form_submission_logs';

    $rows = $wpdb->get_results("SELECT * FROM {$table} ORDER BY created_at DESC LIMIT 200");

    echo '<div class="wrap"><h1>フォーム送信ログ</h1>';
    echo '<table class="widefat striped">';
    echo '<thead><tr>
        <th>ID</th>
        <th>名前</th>
        <th>メール</th>
        <th>IP</th>
        <th>スコア</th>
        <th>判定</th>
        <th>流入</th>
        <th>日時</th>
        <th>操作</th>
      </tr></thead><tbody>';

    foreach ($rows as $r) {

        $blacklist_url = wp_nonce_url(
            add_query_arg(['rsp_blacklist'=>$r->ip_address]),
            'rsp_blacklist_action'
        );

        $detail_url = admin_url('REF_DOMAIN?page=rsp-form-detail&id=' . $r->id);

        list($name, $email) = explode(' / ', $r->memo . ' / ');

        // 判定
        if ($r->risk_score >= 5) {
            $judge = '🚨 危険';
        } elseif ($r->risk_score >= 3) {
            $judge = '⚠ 要確認';
        } else {
            $judge = '正常';
        }

        echo '<tr>';
        echo "<td>{$r->id}</td>";
        echo "<td>{$name}</td>";
        echo "<td>" . rsp_shorten_email($email) . "</td>";
        echo "<td>{$r->ip_address}</td>";
        echo "<td>{$r->risk_score}</td>";
        echo "<td>{$judge}</td>";
        echo "<td>{$r->source}</td>";
        echo "<td>{$r->created_at}</td>";
        echo "<td>
            <a class='button' href='{$detail_url}'>詳細</a>
            <a class='button' href='{$blacklist_url}'>ブラックリスト化</a>
        </td>";
        echo '</tr>';
    }

    echo '</tbody></table></div>';
}

add_action('admin_init', function() {

    if (isset($_GET['rsp_blacklist']) && check_admin_referer('rsp_blacklist_action')) {

        $ip = sanitize_text_field($_GET['rsp_blacklist']);
        $list = rsp_get_blacklist();
        $list[] = $ip;
        rsp_save_blacklist(array_unique($list));

        wp_redirect(remove_query_arg(['rsp_blacklist','_wpnonce']));
        exit;
    }
});

function rsp_render_form_detail() {

    global $wpdb;

    $id = intval($_GET['id'] ?? 0);
    if (!$id) {
        echo '<div class="wrap"><h1>IDが指定されていません</h1></div>';
        return;
    }

    $table = $wpdb->base_prefix . 'form_submission_logs';
    $row = $wpdb->get_row(
        $wpdb->prepare("SELECT * FROM {$table} WHERE id = %d", $id)
    );

    if (!$row) {
        echo '<div class="wrap"><h1>データが見つかりません</h1></div>';
        return;
    }

    // 判定計算
    if ($row->risk_score >= 5) {
        $judge = '🚨 危険';
    } elseif ($row->risk_score >= 3) {
        $judge = '⚠ 要確認';
    } else {
        $judge = '正常';
    }

    echo '<div class="wrap">';
    echo "<h1>フォーム送信詳細 #{$row->id}</h1>";

    echo '<table class="widefat striped"><tbody>';

    echo "<tr><th>IP</th><td>{$row->ip_address}</td></tr>";
    echo "<tr><th>スコア</th><td>{$row->risk_score}</td></tr>";
    echo "<tr><th>判定</th><td>{$judge}</td></tr>";
    echo "<tr><th>流入元</th><td>{$row->source}</td></tr>";
    echo "<tr><th>User Agent</th><td>{$row->user_agent}</td></tr>";
    echo "<tr><th>日時</th><td>{$row->created_at}</td></tr>";

    // 将来追加用
    echo "<tr><th>ISP</th><td>（未取得）</td></tr>";
    echo "<tr><th>国</th><td>（未取得）</td></tr>";

    echo '</tbody></table>';
    echo '</div>';
}

function rsp_render_blacklist_page() {

    global $wpdb;
    $table = $wpdb->base_prefix . 'form_submission_logs';

    $rows = $wpdb->get_results(
        "SELECT * FROM {$table}
         WHERE ip_address IN (
            SELECT option_value FROM {$wpdb->options}
            WHERE option_name = 'rsp_ip_blacklist'
         )
         ORDER BY created_at DESC"
    );

    echo '<div class="wrap"><h1>ブラックリスト一覧</h1>';
    echo '<table class="widefat striped">';
    echo '<thead><tr>
            <th>ID</th>
            <th>名前</th>
            <th>メール</th>
            <th>IP</th>
            <th>スコア</th>
            <th>日時</th>
          </tr></thead><tbody>';

    foreach ($rows as $r) {

        list($name, $email) = explode(' / ', $r->memo . ' / ');

        echo '<tr>';
        echo "<td>{$r->id}</td>";
        echo "<td>{$name}</td>";
        echo "<td>{$email}</td>";
        echo "<td>{$r->ip_address}</td>";
        echo "<td>{$r->risk_score}</td>";
        echo "<td>{$r->created_at}</td>";
        echo '</tr>';
    }

    echo '</tbody></table></div>';
}

/* =====================================
   LPページだけJS読み込み
===================================== */

add_action('wp_enqueue_scripts', function() {

    if (is_page_template('REF_DOMAIN')) {

        wp_enqueue_script(
            'rsp-js',
            plugin_dir_url(__FILE__) . 'REF_DOMAIN',
            [],
            null,
            true
        );

        wp_localize_script('rsp-js', 'rspData', [
            'token' => wp_create_nonce('rsp_lp_nonce')
        ]);
    }
});