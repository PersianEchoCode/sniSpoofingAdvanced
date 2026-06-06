# utils/i18n.py
class I18n:
    def __init__(self, language='en'):
        self.language = language
        self.translations = {
            'fa': {
                'xray_success': "تست اتصال با Xray با موفقیت انجام شد.",
                'verified_check': "در حال بررسی {count} ورودی تاییدشده از config.json.",
                'scanner_start': "اسکن از domains.txt با {count} دامنه شروع شد.",
                'fetching_online': "در حال دریافت دامین‌های جدید از منابع آنلاین.",
                'neighbor_test': "در حال تست همسایه‌ای روی {count} IP موفق قبلی.",
                'direct_probing': "در حال تست مستقیم IPهای Anycast کلادفلر.",
                'no_domain': "هیچ دامنه یا IP سالمی پیدا نشد.",
                'scanner_retry_wait': "هیچ نتیجه‌ای پیدا نشد. اسکن بعد از {seconds} ثانیه دوباره شروع می‌شود.",
                'scanner_retry_start': "زمان انتظار تمام شد؛ اسکن دوباره از ابتدا شروع می‌شود.",
                'server_listen': "سرور روی {host}:{port} در حال گوش دادن است.",
                'connection_still_stable': "اتصال فعلی همچنان پایدار است.",
                'route_recovery_hold': "دامنه فعلی {sni} با IP {ip} موقتاً ناپایدار شد (موج {wave} از {max_waves}). فعلاً همان مسیر حفظ می‌شود.",
                'route_recovery_hold_health': "دامنه فعلی {sni} با IP {ip} موقتاً ناپایدار شد (موج {wave} از {max_waves}، {failures} خطا از {total} رخداد اخیر، نسبت موفقیت {success_percent}٪). فعلاً همان مسیر حفظ می‌شود.",
                'app_started': "برنامه SNI-Spoofing با موفقیت شروع به کار کرد.",
                'support_us': "اگر از این برنامه برای دسترسی به اینترنت آزاد استفاده می‌کنید، لطفاً از ما حمایت کنید.",
                'domain_found_basic': "دامین {sni} در تست اولیه پیدا شد.",
                'domain_found_full': "دامین {sni} با IP {ip} تایید شد.",
                'client_connected': "کلاینت {addr} متصل شد. SNI فعال: {sni}",
                'scanner_force_rescan': "دامنه فعلی بعد از {count} موج ناموفق پایدار نشد؛ پاکسازی کانفیگ فعلی و شروع اسکن کامل...",
                'scanner_force_rescan_health': "دامنه فعلی در پنجرهٔ سلامت اخیر unhealthy شد ({failures} خطا از {total} رخداد، نسبت موفقیت {success_percent}٪ کمتر از {min_success_percent}٪ با بودجهٔ خطای {failure_budget})؛ پاکسازی کانفیگ فعلی و شروع اسکن کامل...",
                'xray_retry': "در حال تست اتصال با کانفیگ {i} از {max}...",
                'xray_fail': "❌ کانفیگ {i} پاسخ نداد (HTTP {code}).",
                'xray_all_fail': "❌ تمامی {max} تست اتصال با هسته Xray ناموفق بود.",
                'xray_validation_skipped_no_configs': "هیچ کانفیگ یا لینک اشتراک معتبری در `v2ray.txt` پیدا نشد؛ تست داخلی Xray فعلاً رد می‌شود.",
                'xray_validation_skipped_service_ready': "برنامه همچنان ران است و مسیر پیدا شده را برای اتصال کلاینت نگه می‌دارد.",
                'xray_validation_skipped_client_hint': "اکنون با کلاینت V2Ray خودتان به آدرس محلی برنامه وصل شوید و کانفیگ‌های شخصی‌تان را از همان کلاینت تست کنید.",
                'xray_suggestion_1': "پیشنهاد: یک فایل متنی بنام v2ray.txt در کنار برنامه ایجاد کنید.",
                'xray_suggestion_2': "سپس حداقل چند کانفیگ سالم و قابل اتصال (Trojan یا VLESS یا VMess) در آن قرار دهید.",
                'xray_suggestion_3': "این کار باعث می‌شود تست‌های اتصال با کانفیگ‌های شخصی شما انجام شود.",
                'log_repeat_summary': "{message} (این پیام {count} بار دیگر در {seconds} ثانیه اخیر تکرار شد.)",
                'xray_validation_short_circuit': "چند رخداد واقعی از ترافیک کلاینت روی مسیر فعال دیده شد؛ تست داخلی Xray متوقف می‌شود و همین مسیر حفظ می‌شود.",
                'connected_configs_saved': "{count} کانفیگ قابل اتصال در {path} ذخیره شد.",
                'connected_configs_hint': "اکنون می‌توانید فایل connected.txt را در کلاینت‌های V2Ray مثل NekoRay یا v2rayN استفاده کنید.",
                'xray_engine_missing': "خطا: هسته Xray در مسیر {path} یافت نشد.",
                'xray_test_execution_error': "خطا در اجرای تست با کانفیگ {index}: {error}",
                'connected_save_error': "خطا در ذخیره connected.txt: {error}",
                'goodbye': "خداحافظ!",
                'user_interrupt': "توقف برنامه توسط کاربر (CTRL+C)...",
                'critical_error': "خطای بحرانی در اجرای برنامه: {error}"
            },
            'en': {
                'xray_success': "Xray connectivity test successful.",
                'verified_check': "Checking {count} verified entries from config.json.",
                'scanner_start': "Scanning domains.txt with {count} domains.",
                'fetching_online': "Fetching fresh domains from online sources.",
                'neighbor_test': "Running neighbor test on {count} previously successful IPs.",
                'direct_probing': "Directly probing Cloudflare Anycast IPs.",
                'no_domain': "No working domain or IP found.",
                'scanner_retry_wait': "No results. Re-scanning in {seconds} seconds.",
                'scanner_retry_start': "Wait time over; starting scan from scratch.",
                'server_listen': "Server listening on {host}:{port}",
                'connection_still_stable': "Current connection is still stable.",
                'route_recovery_hold': "The current route {sni} on {ip} became unstable (wave {wave} of {max_waves}). Keeping it for now.",
                'route_recovery_hold_health': "The current route {sni} on {ip} became unstable (wave {wave} of {max_waves}, {failures} failures across the last {total} observations, success ratio {success_percent}%). Keeping it for now.",
                'app_started': "SNI-Spoofing started successfully.",
                'support_us': "If you use this app for free internet, please support us.",
                'domain_found_basic': "Domain {sni} found in initial test.",
                'domain_found_full': "Domain {sni} with IP {ip} verified.",
                'client_connected': "Client {addr} connected. Active SNI: {sni}",
                'scanner_force_rescan': "The current route stayed unstable after {count} failure waves; clearing it and starting a full re-scan...",
                'scanner_force_rescan_health': "The current route became unhealthy in the recent health window ({failures} failures across {total} observations, success ratio {success_percent}% below {min_success_percent}% with a failure budget of {failure_budget}); clearing it and starting a full re-scan...",
                'xray_retry': "Testing connectivity with config {i} of {max}...",
                'xray_fail': "❌ Config {i} did not respond (HTTP {code}).",
                'xray_all_fail': "❌ All {max} Xray connectivity tests failed.",
                'xray_validation_skipped_no_configs': "No valid configs or subscription URLs were found in v2ray.txt; internal Xray validation is skipped for now.",
                'xray_validation_skipped_service_ready': "The app is still running and keeps the discovered route ready for client connections.",
                'xray_validation_skipped_client_hint': "Connect through your V2Ray client to the local app and test your personal configs from the client side.",
                'xray_suggestion_1': "Suggestion: Create a file named v2ray.txt next to the app.",
                'xray_suggestion_2': "Add several working Trojan, VLESS, or VMess configs to it.",
                'xray_suggestion_3': "This will allow connectivity tests with your personal configs.",
                'log_repeat_summary': "{message} (repeated {count} more times within the last {seconds} seconds.)",
                'xray_validation_short_circuit': "Repeated live client traffic confirmed the active route; stopping internal Xray validation and keeping the current route.",
                'connected_configs_saved': "{count} reachable configs were saved to {path}.",
                'connected_configs_hint': "You can now use connected.txt in V2Ray clients such as NekoRay or v2rayN.",
                'xray_engine_missing': "Error: Xray core was not found at {path}.",
                'xray_test_execution_error': "Error while testing config {index}: {error}",
                'connected_save_error': "Error while saving connected.txt: {error}",
                'goodbye': "Goodbye!",
                'user_interrupt': "Program stopped by user (CTRL+C)...",
                'critical_error': "Critical error during execution: {error}"
            }
        }

    def t(self, key, **kwargs):
        lang_dict = self.translations.get(self.language, self.translations['en'])
        template = lang_dict.get(key, self.translations['en'].get(key, key))
        try:
            return template.format(**kwargs)
        except (KeyError, ValueError):
            return template

# Global i18n instance (will be updated after config load)
translator = I18n('en')
