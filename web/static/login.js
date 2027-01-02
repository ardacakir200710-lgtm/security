(() => {
  const form = document.getElementById("login-form");
  const submit = document.getElementById("submit");
  const error = document.getElementById("login-error");

  form.addEventListener("submit", async event => {
    event.preventDefault();
    error.textContent = "";
    submit.disabled = true;
    try {
      const response = await fetch("/api/auth/login", {
        method: "POST",
        credentials: "same-origin",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          username: form.elements.username.value,
          password: form.elements.password.value,
        }),
      });
      if (!response.ok) {
        error.textContent = response.status === 429
          ? "Çok fazla deneme yapıldı. Lütfen daha sonra tekrar deneyin."
          : "Kullanıcı adı veya parola hatalı.";
        form.elements.password.value = "";
        return;
      }
      window.location.replace("/");
    } catch {
      error.textContent = "Sunucuya bağlanılamadı. Lütfen tekrar deneyin.";
    } finally {
      submit.disabled = false;
    }
  });
})();
