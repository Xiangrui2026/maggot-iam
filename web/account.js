const avatarForm = document.querySelector('#avatar-form');
const avatarStatus = document.querySelector('#avatar-status');
const resetAvatar = document.querySelector('#reset-avatar');
const csrf = document.querySelector('meta[name="csrf-token"]').content;

async function changeAvatar(method, image, button) {
  button.disabled = true;
  avatarStatus.textContent = '保存中…';
  try {
    const headers = {'X-CSRF-Token': csrf};
    if (image) headers['Content-Type'] = 'application/octet-stream';
    const response = await fetch('/account/avatar', {method, headers, body: image});
    if (response.ok) { window.location.reload(); return; }
    if (response.status === 401) throw new Error('会话已过期，请重新登录。');
    if (response.status === 400 || response.status === 413) throw new Error('请上传尺寸不超过 2048 × 2048、大小不超过 1 MB 的 PNG、JPEG 或 WebP。');
    throw new Error('暂时无法保存头像，请稍后再试。');
  } catch (error) { avatarStatus.textContent = error.message; }
  finally { button.disabled = false; }
}

avatarForm.addEventListener('submit', event => {
  event.preventDefault();
  const image = avatarForm.elements.avatar.files[0];
  if (!image) return;
  if (image.size > 1024 * 1024) { avatarStatus.textContent = '图片最大为 1 MB。'; return; }
  changeAvatar('POST', image, event.submitter || avatarForm.querySelector('button[type="submit"]'));
});

resetAvatar.addEventListener('click', () => changeAvatar('DELETE', undefined, resetAvatar));
