use super::*;
use browser::Request;
pub const SCRIPT: &str = include_str!("auth.js");
const CSS: &str = include_str!("auth.css");

pub fn escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}
pub fn shell(title: &str, description: &str, content: &str) -> Response {
    Html(format!(r##"<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{title} · Maggot IAM</title><style>{CSS}</style></head>
<body><main><div class="brand"><svg width="36" height="36" viewBox="0 0 40 40" fill="none" aria-hidden="true"><rect width="40" height="40" rx="12" fill="#3159d9"/><path d="M9 28V12L20 23L31 12V28" stroke="white" stroke-width="4" stroke-linejoin="round" stroke-linecap="round"/><path d="M17 11L20 14L23 11" stroke="#a8e9ff" stroke-width="3.5" stroke-linecap="round" stroke-linejoin="round"/></svg>Maggot IAM</div>
<section aria-labelledby="title"><h1 id="title">{title}</h1><p>{description}</p>{content}</section>
<footer><svg aria-hidden="true" width="15" height="15" viewBox="0 0 24 24" stroke="currentColor" stroke-width="1.8" fill="none"><rect x="5" y="10" width="14" height="11" rx="3"/><path d="M8 10V7a4 4 0 0 1 8 0v3M12 14v3"/></svg>统一身份认证</footer></main><script>{SCRIPT}</script></body></html>"##)).into_response()
}
pub fn pass(name: &str, label: &str, new: bool) -> String {
    let (hint, options) = if new {
        (
            "至少 12 位字符",
            r#"autocomplete="new-password" minlength="12""#,
        )
    } else {
        ("请输入密码", r#"autocomplete="current-password""#)
    };
    format!(
        r#"<div><label for="{name}">{label}</label><div class="pass" style="margin-top:8px"><input type="password" id="{name}" name="{name}" {options} placeholder="{hint}" required><button type="button" class="eye" aria-label="显示密码" aria-pressed="false"><svg aria-hidden="true" width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round"><path d="M2 12Q12 -3 22 12Q12 27 2 12Z"/><circle cx="12" cy="12" r="3"/><path class="slash" display="none" d="M4 4L20 20"/></svg></button></div></div>"#
    )
}
pub fn pin(name: &str) -> String {
    format!(
        r#"<label>6 位动态码<input name="{name}" class="pin" type="text" inputmode="numeric" pattern="[0-9]{{6}}" maxlength="6" autocomplete="one-time-code" placeholder="······" autofocus required></label>"#
    )
}
pub fn link(q: &Request, prompt: &str) -> String {
    let mut query = url::form_urlencoded::Serializer::new(String::new());
    if let Value::Object(map) = json!(q) {
        for (k, v) in map {
            if k == "prompt" {
                continue;
            }
            match v {
                Value::String(s) => {
                    query.append_pair(&k, &s);
                }
                Value::Number(n) => {
                    query.append_pair(&k, &n.to_string());
                }
                _ => {}
            }
        }
    }
    query.append_pair("prompt", prompt);
    format!(
        "{REALM}/protocol/openid-connect/auth?{}",
        escape(&query.finish())
    )
}
pub fn first(
    q: &Request,
    allow_signup: bool,
    username: &str,
) -> (&'static str, String, String, &'static str, String) {
    let register = q.prompt.as_deref() == Some("create");
    let target = match q.client_id.as_str() {
        "shiku-web" => "石库",
        "maggot-drop-web" => "Maggot Drop",
        "beta-cho-www-check" => "βChO 化学竞赛教学工作台",
        _ => "Maggot IAM",
    };
    let (title, detail, submit) = if register {
        (
            "创建账号",
            format!("注册后继续访问 {target}。"),
            "注册并继续",
        )
    } else if q.kc_action.is_some() {
        (
            "确认你的身份",
            "请输入当前账号和密码，再修改安全设置。".into(),
            "继续",
        )
    } else {
        ("登录", format!("使用统一账号继续访问 {target}。"), "登录")
    };
    let label = if register {
        "用户名"
    } else {
        "用户名或邮箱"
    };
    let hint = if register {
        "设置用户名"
    } else {
        "请输入用户名或邮箱"
    };
    let mut fields = format!(
        r#"<label>{label}<input name="username" value="{}" autocomplete="username" autocapitalize="none" spellcheck="false" placeholder="{hint}" maxlength="255" required></label>{}"#,
        escape(username),
        pass(
            "password",
            if register { "设置密码" } else { "密码" },
            register
        )
    );
    fields.push_str(r#"<div><label class="trust"><input name="rememberMe" type="checkbox">信任此设备，保持登录 5 天</label><small class="hint">不勾选时登录 30 分钟。公用设备请勿勾选。</small></div>"#);
    let switch = if register {
        format!(r#"已有账号？<a href="{}">返回登录</a>"#, link(q, "login"))
    } else if q.kc_action.is_some() {
        r#"<a href="/">取消并返回账号中心</a>"#.to_string()
    } else if allow_signup {
        format!(
            r#"还没有账号？<a href="{}">立即注册</a>"#,
            link(q, "create")
        )
    } else {
        r#"<a href="/register">注册普通账号</a>"#.to_owned()
    };
    (title, detail, fields, submit, switch)
}
pub fn form(
    title: &str,
    description: &str,
    fields: &str,
    submit: &str,
    links: &str,
    error: &str,
) -> Response {
    let alert = if error.is_empty() {
        String::new()
    } else {
        format!(r#"<p class="error" role="alert">{error}</p>"#)
    };
    shell(
        title,
        description,
        &format!(
            r#"<form method="post">{alert}{fields}<button type="submit">{submit}</button></form><p class="switch">{links}</p>"#
        ),
    )
}
