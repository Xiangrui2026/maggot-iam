use super::*;
#[test]
fn rfc6238() {
    assert_eq!(credentials::otp(b"12345678901234567890", 1), "287082");
}
#[sqlx::test(migrations = "./migrations")]
#[ignore = "isolated postgres only"]
async fn browser_and_service(db: PgPool) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let issuer = format!("{origin}{REALM}");
    let base = format!("{issuer}/protocol/openid-connect");
    let callback = "https://client.example/callback";
    let clients=serde_json::from_value(json!({
 "maggot-web":{"browser_scopes":["profile"],"backchannel":format!("{origin}/events"),"redirects":[callback],"logout":["https://client.example/"],"secret_hash":hash("web")},
 "maggot-iam-directory":{"service_sub":"read","secret_hash":hash("read-token")},
 "maggot-iam-sync":{"service_sub":"write","secret_hash":hash("write-token")},
 "combined":{"service_sub":"service-id","secret_hash":hash("svc"),"service_scopes":["authz.check"],"redirects":[callback]}
 })).unwrap();
    let p = provider(
        db.clone(),
        issuer.clone(),
        clients,
        RsaPrivateKey::new(&mut OsRng, 2048).unwrap(),
    )
    .unwrap();
    let (send, mut recv) = tokio::sync::mpsc::channel::<String>(4);
    let app = routes(p.clone()).route(
        "/events",
        post(
            move |Form(data): Form<HashMap<String, String>>| async move {
                send.send(data["logout_token"].clone()).await.unwrap();
                StatusCode::OK
            },
        ),
    );
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let discovery: Value = http
        .get(format!("{issuer}/.well-known/openid-configuration"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(discovery["issuer"], issuer);
    let post = |v: Value| http.post(format!("{base}/token")).form(&v).send();
    let service = json!({"grant_type":"client_credentials","client_id":"combined","client_secret":"svc","scope":"authz.check"});
    let basic = http
        .post(format!("{base}/token"))
        .basic_auth("combined", Some("svc"))
        .form(&[("grant_type", "client_credentials")])
        .send()
        .await
        .unwrap();
    assert_eq!(basic.status(), 200);
    let mut bad = service.clone();
    bad["scope"] = json!("iam.admin");
    assert_eq!(post(bad).await.unwrap().status(), 400);
    let machine: Value = post(service).await.unwrap().json().await.unwrap();
    let mut val = Validation::new(Algorithm::RS256);
    val.set_audience(&["maggot-authz-api"]);
    let claims = jsonwebtoken::decode::<Value>(
        machine["access_token"].as_str().expect("machine"),
        &p.verify,
        &val,
    )
    .unwrap()
    .claims;
    assert_eq!(claims["sub"], "service-id");
    let verifier = random();
    let auth = json!({"client_id":"maggot-web","response_type":"code","redirect_uri":callback,"state":"opaque","scope":"openid profile","nonce":"expected","code_challenge_method":"S256","code_challenge":hash(&verifier)});
    let start = |v: &Value| http.get(format!("{base}/auth")).query(v);
    let mut wrong = auth.clone();
    wrong["redirect_uri"] = json!("https://other.example");
    assert_eq!(start(&wrong).send().await.unwrap().status(), 400);
    for (prompt, ttl) in [("create", 1800), ("login", 432000)] {
        let mut a = auth.clone();
        a["prompt"] = json!(prompt);
        let r = start(&a).send().await.unwrap();
        assert_eq!(r.status(), 200);
        let cookie = r.headers()["set-cookie"]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned();
        let html = r.text().await.unwrap();
        assert!(!html.contains("name=\"otp\""));
        assert!(html.contains(if prompt == "login" {
            "立即注册"
        } else {
            "返回登录"
        }));
        assert!(
            html.contains("code_challenge=")
                && html.contains("state=opaque")
                && html.contains("nonce=expected")
        );
        let flow = html
            .split("name=\"flow\" value=\"")
            .nth(1)
            .unwrap()
            .split('"')
            .next()
            .unwrap();
        let mut fields = json!({"flow":flow,"username":"tester","password":"sample-password-123"});
        if ttl > 1800 {
            fields["rememberMe"] = json!("on")
        }
        let submit = || {
            http.post(format!("{base}/auth"))
                .header("origin", &origin)
                .header("cookie", &cookie)
                .form(&fields)
                .send()
        };
        let r = submit().await.unwrap();
        if r.status() != 303 {
            panic!("login {}", r.text().await.unwrap())
        }
        assert_eq!(
            sqlx::query_scalar::<_, i64>("SELECT count(*) FROM native_limits WHERE name=$1")
                .bind(hash("login:tester"))
                .fetch_one(&db)
                .await
                .unwrap(),
            0
        );
        assert_eq!(submit().await.unwrap().status(), 400);
        let session = r.headers()["set-cookie"].to_str().unwrap();
        assert!(session.contains(&format!("Max-Age={ttl}")));
        let cookie = session.split(';').next().unwrap();
        let url = Url::parse(r.headers()["location"].to_str().unwrap()).unwrap();
        let args: HashMap<_, _> = url.query_pairs().collect();
        assert_eq!(args["state"], "opaque");
        let mut exchange = json!({"grant_type":"authorization_code","client_id":"maggot-web","client_secret":"web","redirect_uri":callback,"code":args["code"],"code_verifier":random()});
        assert_eq!(post(exchange.clone()).await.unwrap().status(), 400);
        exchange["code_verifier"] = json!(verifier);
        let (a, b) = tokio::join!(post(exchange.clone()), post(exchange));
        let (mut ok, mut failed) = (a.unwrap(), b.unwrap());
        if !ok.status().is_success() {
            std::mem::swap(&mut ok, &mut failed)
        }
        assert_eq!(failed.status(), 400);
        let tokens: Value = ok.json().await.unwrap();
        val.set_audience(&["maggot-web"]);
        let id = jsonwebtoken::decode::<Value>(
            tokens["id_token"].as_str().expect("id"),
            &p.verify,
            &val,
        )
        .unwrap()
        .claims;
        assert_eq!(id["nonce"], "expected");
        assert_eq!(
            id["iam_session_expires_at"].as_i64().unwrap() - id["auth_time"].as_i64().unwrap(),
            ttl
        );
        let info = || {
            http.get(format!("{base}/userinfo"))
                .bearer_auth(tokens["access_token"].as_str().unwrap())
                .send()
        };
        assert_eq!(info().await.unwrap().status(), 200);
        assert_eq!(
            start(&auth)
                .header("cookie", cookie)
                .send()
                .await
                .unwrap()
                .status(),
            303
        );
        let mut elevated = auth.clone();
        elevated["acr_values"] = json!("2");
        assert_eq!(
            start(&elevated)
                .header("cookie", cookie)
                .send()
                .await
                .unwrap()
                .status(),
            200
        );
        let refresh = json!({"grant_type":"refresh_token","refresh_token":tokens["refresh_token"],"client_id":"maggot-web","client_secret":"web"});
        assert_eq!(post(refresh.clone()).await.unwrap().status(), 200);
        assert_eq!(post(refresh).await.unwrap().status(), 400);
        let out = http
            .post(format!("{base}/logout"))
            .query(&[
                ("client_id", "maggot-web"),
                ("post_logout_redirect_uri", "https://client.example/"),
            ])
            .header("origin", &origin)
            .header("cookie", cookie)
            .send()
            .await
            .unwrap();
        assert_eq!(out.status(), 303);
        assert_eq!(info().await.unwrap().status(), 401);
        assert!(logout::deliver(&p, &http).await.unwrap());
        let event = recv.try_recv().unwrap();
        let claims = jsonwebtoken::decode::<Value>(&event, &p.verify, &val)
            .unwrap()
            .claims;
        assert_eq!(claims["sid"], id["sid"]);
        assert!(claims["events"]["http://schemas.openid.net/event/backchannel-logout"].is_object());
        assert!(!logout::deliver(&p, &http).await.unwrap());
    }

    let dir = format!("{origin}/identity/admin/realms/maggot-iam/users");
    let reader:Value=post(json!({"grant_type":"client_credentials","client_id":directory::READ,"client_secret":"read-token"})).await.unwrap().json().await.unwrap();
    let writer:Value=post(json!({"grant_type":"client_credentials","client_id":directory::WRITE,"client_secret":"write-token"})).await.unwrap().json().await.unwrap();
    let read = reader["access_token"].as_str().unwrap();
    let write = writer["access_token"].as_str().unwrap();
    assert_eq!(
        http.get(&dir)
            .bearer_auth(machine["access_token"].as_str().unwrap())
            .send()
            .await
            .unwrap()
            .status(),
        401
    );
    let list: Vec<Value> = http
        .get(&dir)
        .bearer_auth(read)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(list.len(), 1);
    let sub = list[0]["id"].as_str().unwrap();
    assert_eq!(list[0]["username"], "tester");
    let disable = |token: &str| {
        http.put(format!("{dir}/{sub}"))
            .bearer_auth(token)
            .json(&json!({"enabled":false}))
            .send()
    };
    assert_eq!(disable(read).await.unwrap().status(), 401);
    sqlx::query("INSERT INTO native_sessions VALUES('dummy',$1,$2,'1',$3,$4)")
        .bind(Uuid::new_v4())
        .bind(sub)
        .bind(now())
        .bind(now() + 1800)
        .execute(&db)
        .await
        .unwrap();
    assert_eq!(disable(write).await.unwrap().status(), 204);
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM native_sessions")
            .fetch_one(&db)
            .await
            .unwrap(),
        0
    );
    // Imported users with an enrollment requirement must not get a code on password alone.
    sqlx::query("UPDATE native_users SET username='pending', enabled=true, require_otp=true")
        .execute(&db)
        .await
        .unwrap();
    let mut elevated = auth.clone();
    elevated["acr_values"] = json!("2");
    let submit_flow = |cookie: String, flow: String, otp: String| {
        http.post(format!("{base}/auth")).header("origin",&origin).header("cookie",cookie).form(&json!({"flow":flow,"username":"pending","password":"sample-password-123","new_otp":otp})).send()
    };
    let parse = |html: &str| {
        html.split(r#"name="flow" value=""#)
            .nth(1)
            .unwrap()
            .split('"')
            .next()
            .unwrap()
            .to_owned()
    };
    let cookie = |r: &reqwest::Response| {
        r.headers()["set-cookie"]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned()
    };
    let page = start(&elevated).send().await.unwrap();
    let enrollment = submit_flow(
        cookie(&page),
        parse(&page.text().await.unwrap()),
        String::new(),
    )
    .await
    .unwrap();
    assert_eq!(enrollment.status(), 200);
    assert!(!enrollment.headers().contains_key("location"));
    let csrf = cookie(&enrollment);
    let html = enrollment.text().await.unwrap();
    let secret = data_encoding::BASE32_NOPAD
        .decode(
            html.split("<code>")
                .nth(1)
                .unwrap()
                .split('<')
                .next()
                .unwrap()
                .as_bytes(),
        )
        .unwrap();
    let otp = credentials::otp(&secret, now() / 30);
    let response = submit_flow(csrf, parse(&html), otp).await.unwrap();
    assert_eq!(response.status(), 303);
    let session = cookie(&response);
    let account = http
        .get(format!("{issuer}/account/account-security/signing-in"))
        .header("cookie", session)
        .send()
        .await
        .unwrap();
    assert_eq!(account.status(), 200);
    assert!(!account.text().await.unwrap().contains("name=\"csrf\""));
    assert_eq!(
        sqlx::query_scalar::<_, String>("SELECT acr FROM native_sessions")
            .fetch_one(&db)
            .await
            .unwrap(),
        "2"
    );
    sqlx::query("UPDATE native_users SET last_step=-1 WHERE username='pending'")
        .execute(&db)
        .await
        .unwrap();
    let first = start(&elevated).send().await.unwrap();
    let csrf = cookie(&first);
    let html = first.text().await.unwrap();
    assert!(!html.contains("name=\"otp\""));
    let second = submit_flow(csrf, parse(&html), String::new())
        .await
        .unwrap();
    assert_eq!(second.status(), 200);
    assert!(!second.headers().contains_key("location"));
    let binding = cookie(&second);
    let body = second.text().await.unwrap();
    assert!(body.contains("name=\"otp\"") && !body.contains("name=\"password\""));
    let finish = |cookie: String, flow: String, otp: String| {
        http.post(format!("{base}/auth"))
            .header("origin", &origin)
            .header("cookie", cookie)
            .form(&json!({"flow":flow,"otp":otp}))
            .send()
    };
    assert_eq!(
        finish("wrong=1".into(), parse(&body), "111111".into())
            .await
            .unwrap()
            .status(),
        400
    );
    let retry = finish(binding.clone(), parse(&body), "wrong".into())
        .await
        .unwrap();
    assert_eq!(retry.status(), 400);
    let new_binding = cookie(&retry);
    let retry_body = retry.text().await.unwrap();
    assert!(retry_body.contains("动态码不正确"));
    assert_eq!(
        finish(binding, parse(&body), credentials::otp(&secret, now() / 30))
            .await
            .unwrap()
            .status(),
        400
    );
    let ok = finish(
        new_binding,
        parse(&retry_body),
        credentials::otp(&secret, now() / 30),
    )
    .await
    .unwrap();
    assert_eq!(ok.status(), 303);
    assert!(
        ok.headers()["set-cookie"]
            .to_str()
            .unwrap()
            .contains("Max-Age=1800")
    );
    server.abort();
}
#[sqlx::test(migrations = "./migrations")]
#[ignore = "isolated postgres only"]
async fn legacy_credentials_and_rollback(db: PgPool) {
    use argon2::{Algorithm as Alg, Argon2, Params, Version};
    let argon = Argon2::new(
        Alg::Argon2id,
        Version::V0x13,
        Params::new(7168, 5, 1, Some(32)).unwrap(),
    );
    let salt = b"random-test-salt";
    let mut bytes = [0; 32];
    argon
        .hash_password_into(b"local-fixture-password", salt, &mut bytes)
        .unwrap();
    let password = json!({"type":"password",
 "credentialData":json!({"algorithm":"argon2","hashIterations":5,"additionalParameters":{"type":["id"],"version":["1.3"],"memory":["7168"],"parallelism":["1"],"hashLength":["32"]}}).to_string(),
 "secretData":json!({"salt":STANDARD.encode(salt),"value":STANDARD.encode(bytes)}).to_string()});
    let otp = json!({"type":"otp","credentialData":json!({"subType":"totp","digits":6,"period":30,"algorithm":"HmacSHA1"}).to_string(),"secretData":json!({"value":"12345678901234567890"}).to_string()});
    let a = json!({"id":"stable","username":"fixture","createdTimestamp":100,"enabled":true,"emailVerified":false,"credentials":[password,otp]});
    let vault = vault::Vault::new(&[3; 32]).unwrap();
    let mut b = json!({"id":"pending","username":"pending","createdTimestamp":123,"enabled":true,"emailVerified":false,"requiredActions":["UNKNOWN"],"credentials":[password]});
    assert!(
        import::load(&db, &vault, &serde_json::to_vec(&[&a, &b]).unwrap())
            .await
            .is_err()
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM native_users")
            .fetch_one(&db)
            .await
            .unwrap(),
        0
    );
    b["requiredActions"] = json!(["CONFIGURE_TOTP"]);
    let bytes = serde_json::to_vec(&[a, b]).unwrap();
    assert_eq!(import::load(&db, &vault, &bytes).await.unwrap(), 2);
    assert!(import::load(&db, &vault, &bytes).await.is_err());
    let (phc, key): (String, Vec<u8>) =
        sqlx::query_as("SELECT password_hash,otp FROM native_users WHERE sub='stable'")
            .fetch_one(&db)
            .await
            .unwrap();
    use argon2::PasswordVerifier;
    let h = argon2::PasswordHash::new(&phc).unwrap();
    argon2::Argon2::default()
        .verify_password(b"local-fixture-password", &h)
        .unwrap();
    assert_eq!(
        credentials::otp(&vault.open("stable", &key).unwrap(), 1),
        "287082"
    );
    assert!(
        sqlx::query_scalar::<_, bool>(
            "SELECT require_otp AND otp IS NULL FROM native_users WHERE sub='pending'"
        )
        .fetch_one(&db)
        .await
        .unwrap()
    );
}
