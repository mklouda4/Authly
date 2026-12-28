// Společný design systém – nativní <dialog> pro Blazor (wwwroot/js/modal.js). Používá ho Modal.razor.

export function open(dialog, dotnet, dismissable) {
  dialog._opener = document.activeElement;
  dialog._onCancel = e => {
    e.preventDefault();
    if (dismissable) dotnet.invokeMethodAsync('RequestClose');
  };
  // Klik na podklad: obsah vyplňuje celý <dialog>, takže cíl == dialog jen mimo obsah.
  dialog._onClick = e => {
    if (e.target === dialog && dismissable) dotnet.invokeMethodAsync('RequestClose');
  };
  dialog.addEventListener('cancel', dialog._onCancel);
  dialog.addEventListener('click', dialog._onClick);
  if (!dialog.open) dialog.showModal();
}

export function close(dialog) {
  if (!dialog) return;
  dialog.removeEventListener('cancel', dialog._onCancel);
  dialog.removeEventListener('click', dialog._onClick);
  if (dialog.open) dialog.close();
  dialog._opener?.focus?.();
}
