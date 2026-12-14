var options = new CookieOptions { HttpOnly = false };
Response.Cookies.Append("session", id, new CookieOptions { Secure = false });
cookie.HttpOnly = false;
services.ConfigureApplicationCookie(o => o.Cookie.SecurePolicy = CookieSecurePolicy.None);
var safe = new CookieOptions { HttpOnly = true, Secure = true };
var link = new Endpoint { Secure = false };
