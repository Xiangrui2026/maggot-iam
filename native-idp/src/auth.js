document.querySelectorAll('.eye').forEach(button => {
  const input = button.previousElementSibling;
  button.style.display = 'flex';
  button.addEventListener('click', () => {
    const show = input.type === 'password';
    input.type = show ? 'text' : 'password';
    button.setAttribute('aria-pressed', String(show));
    button.setAttribute('aria-label', show ? '隐藏密码' : '显示密码');
  });
});
document.querySelectorAll('.pin').forEach(input => {
  input.addEventListener('paste', event => {
    const value = event.clipboardData?.getData('text').replace(/[\s-]/g, '');
    if (/^[0-9]{6}$/.test(value)) {
      event.preventDefault();
      input.value = value;
    }
  });
});
