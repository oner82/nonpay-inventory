(() => {
  window.createReceiptsModule = (context) => {
    const state = new Proxy({}, {
      get(_target, property) { return context.getState()[property]; },
      set(_target, property, value) { context.getState()[property] = value; return true; }
    });
    const app = context.getApp();
    const {
      canRegisterNonpayReceipts,
      canManageLandingReceipts,
      canManageReceipts,
      currentUserRole,
      productCategory,
      productCategoryLabel,
      productDisplaySort,
      escapeHtml,
      num,
      renderLandingBoard,
      receiptHistoryFiltersHtml,
      renderReceiptHistory,
      renderReceiptHistoryList,
      receiptProduct,
      receiptProductName,
      receiptDateValue,
      receiptStockDelta,
      captureLandingBoardOpenState,
      sameId,
      today,
      auditUpdateFields,
      auditCreateFields,
      reconcileProductStocks,
      render,
      saveState,
      normalizedName,
      byName,
      exportReceiptHistory,
      productById,
      isVendorManagedProduct,
      uid,
      landingUsageLines
    } = context;
    let receiptHistoryType = "nonpay";

const landingCarryoverProducts = () => state.products
  .filter(item => item.active !== false)
  .filter((item) => !["비급여", "약물"].includes(productCategory(item.category)) && !window.ORPurchase.isPurchase(item) && !isVendorManagedProduct?.(item))
  .slice()
  .sort((a, b) => productDisplaySort(productCategory(a.category))(a, b) || byName(a, b));

const nonpayReceiptProducts = () => state.products
  .filter(item => item.active !== false)
  .filter((item) => productCategory(item.category) === "비급여")
  .slice()
  .sort(productDisplaySort("비급여"));
const purchaseReceiptProducts = (medication = false) => state.products
  .filter(item => item.active !== false)
  .filter((item) => medication ? item.category === "약물" : window.ORPurchase.isPurchase(item))
  .slice().sort(byName);

const renderReceipts = () => {
  const canEnterReceipts = canRegisterNonpayReceipts();
  const canEnterLanding = canManageLandingReceipts();
  const canViewReceiptHistory = canManageReceipts();
  const allowedReceiptViews = [
    ...(canEnterReceipts ? ["nonpay", "purchase", "medication"] : []),
    ...(canEnterLanding ? ["landing"] : []),
    ...(canViewReceiptHistory ? ["history"] : []),
    ...(canEnterReceipts ? ["loan"] : [])
  ];
  const activeReceiptView = context.getCurrentReceiptView();
  const receiptView = allowedReceiptViews.includes(activeReceiptView) ? activeReceiptView : allowedReceiptViews[0];
  const medicationView = receiptView === "medication";
  const ordinaryLabel = medicationView ? "약물" : "구매재료";
  return `
  <section class="grid">
    <div class="receipt-tabs">
      ${canEnterReceipts ? `<button class="receipt-tab ${receiptView === "nonpay" ? "active" : ""}" data-receipt-view="nonpay" type="button">비급여 입고관리</button>` : ""}
      ${canEnterReceipts ? `<button class="receipt-tab ${receiptView === "purchase" ? "active" : ""}" data-receipt-view="purchase" type="button">구매재료 입고</button>` : ""}
      ${canEnterReceipts ? `<button class="receipt-tab ${medicationView ? "active" : ""}" data-receipt-view="medication" type="button">약물 입고</button>` : ""}
      ${canEnterLanding ? `<button class="receipt-tab ${receiptView === "landing" ? "active" : ""}" data-receipt-view="landing" type="button">랜딩 입고관리</button>` : ""}
      ${canViewReceiptHistory ? `<button class="receipt-tab ${receiptView === "history" ? "active" : ""}" data-receipt-view="history" type="button">입고내역</button>` : ""}
      ${canEnterReceipts ? `<button class="receipt-tab ${receiptView === "loan" ? "active" : ""}" data-receipt-view="loan" type="button">타부서 대여</button>` : ""}
    </div>
    ${receiptView === "nonpay" ? `
      <form class="card receipt-wide" id="nonpayReceiptForm">
        <h2>비급여 입고 등록</h2>
        ${currentUserRole() === "receiver" ? `<p class="receipt-safety-note">입고담당자 권한입니다. 비급여 입고 수량만 저장할 수 있고, 랜딩 입고·입고내역 수정·삭제는 책임사용자 이상에게 요청해 주세요.</p>` : ""}
        <label for="nonpayReceiptProduct">제품 선택</label>
        <select id="nonpayReceiptProduct" required>
          <option value="">비급여 제품을 선택하세요</option>
          ${nonpayReceiptProducts().map((item) => `<option value="${item.id}">${escapeHtml(item.name)} / 현재고 ${num(item.stock)}</option>`).join("")}
        </select>
        <label for="nonpayReceiptDate">입고일</label>
        <input id="nonpayReceiptDate" type="date" value="${today()}" required>
        <label for="nonpayReceiptQty">입고 수량</label>
        <input id="nonpayReceiptQty" type="number" min="1" value="1" required>
        <label for="nonpayReceiptMemo">메모</label>
        <textarea id="nonpayReceiptMemo" class="memo-input" placeholder="메모 입력(선택)"></textarea>
        <div class="actions"><button type="submit">비급여 입고 저장</button></div>
      </form>
    ` : ""}
    ${receiptView === "purchase" || medicationView ? `
      <form class="card receipt-wide" id="purchaseReceiptForm">
        <h2>${ordinaryLabel} 입고 등록</h2>
        <p class="helper">${medicationView ? "약제부에서 받은 약물을 실물 개수로 입력하세요. 현재고 미확정 품목은 실사 확정 전까지 입고·사용량만 기록합니다." : "구매팀에서 도착한 수량을 저장하면 해당 창고 현재고에 더해집니다."}</p>
        <label for="purchaseReceiptProduct">제품 선택</label>
        <select id="purchaseReceiptProduct" required><option value="">입고할 제품을 선택하세요</option>${purchaseReceiptProducts(medicationView).map((item) => `<option value="${item.id}">${escapeHtml(item.medicationCode || item.orderCode || "코드 미등록")} / ${escapeHtml(item.name)} / ${escapeHtml(window.ORPurchase.stockText(item))}</option>`).join("")}</select>
        <p id="purchaseReceiptUnit" class="helper">제품 선택 후 입고 단위를 확인하세요.</p>
        <div class="row two"><div><label for="purchaseReceiptDate">입고일</label><input id="purchaseReceiptDate" type="date" value="${today()}" required></div><div><label for="purchaseReceiptQty">입고 수량 (${medicationView ? "실물 개수" : "신청 단위"})</label><input id="purchaseReceiptQty" type="number" min="1" step="1" value="1" required></div></div>
        <label for="purchaseReceiptMemo">메모</label><textarea id="purchaseReceiptMemo" class="memo-input" placeholder="발주번호 등(선택)"></textarea>
        <div class="actions"><button type="submit">${ordinaryLabel} 입고 저장</button></div>
      </form>
    ` : ""}
    ${receiptView === "loan" ? `
      <form class="card receipt-wide" id="departmentLoanForm">
        <h2>타부서 대여 등록</h2>
        <p class="helper">응급실·병동 등에 비급여 제품을 빌려준 경우 사용합니다. 저장하면 현재고에서 차감되고, 다음날 대시보드에 전날 대여 수량으로 표시됩니다.</p>
        <label for="loanProduct">제품 선택</label>
        <select id="loanProduct" required>
          <option value="">비급여 제품을 선택하세요</option>
          ${nonpayReceiptProducts().map((item) => `<option value="${item.id}">${escapeHtml(item.name)} / 현재고 ${num(item.stock)}</option>`).join("")}
        </select>
        <div class="row two">
          <div>
            <label for="loanQty">대여 수량</label>
            <input id="loanQty" type="number" min="1" value="1" required>
          </div>
          <div>
            <label for="loanDate">대여일</label>
            <input id="loanDate" type="date" value="${today()}" required>
          </div>
        </div>
        <label for="loanDepartment">대여 부서</label>
        <input id="loanDepartment" placeholder="예: 응급실, 병동, 외래">
        <label for="loanMemo">메모</label>
        <textarea id="loanMemo" class="memo-input" placeholder="예: 응급 처방 예정, 병동 요청자명 등"></textarea>
        <div class="actions"><button type="submit">대여 저장</button></div>
      </form>
    ` : ""}
    ${receiptView === "landing" ? `
      <form class="card receipt-wide" id="landingCarryoverReceiptForm">
        <h2>이월 랜딩 입고 등록</h2>
        <p class="helper">프로그램 사용 시작 전 이미 사용했지만 아직 받지 못했던 랜딩 제품을 받았을 때 사용합니다. 사용내역과 연결하지 않고 현재고와 입고내역에만 반영됩니다.</p>
        <label for="landingCarryoverProduct">제품 선택</label>
        <select id="landingCarryoverProduct" required>
          <option value="">랜딩 제품을 선택하세요</option>
          ${landingCarryoverProducts().map((item) => `<option value="${item.id}">${escapeHtml(item.name)}${item.company ? ` / ${escapeHtml(item.company)}` : ""}${item.subcategory ? ` / ${escapeHtml(item.subcategory)}` : ""} / 현재고 ${num(item.stock)}</option>`).join("")}
        </select>
        <label for="landingCarryoverQty">입고 수량</label>
        <input id="landingCarryoverQty" type="number" min="1" value="1" required>
        <label for="landingCarryoverMemo">메모</label>
        <textarea id="landingCarryoverMemo" class="memo-input" placeholder="예: 프로그램 시작 전 사용분 보충"></textarea>
        <div class="actions"><button type="submit">이월 랜딩 입고 저장</button></div>
      </form>
      <div class="card receipt-wide">
        <h2>랜딩 입고 확인</h2>
        ${renderLandingBoard()}
      </div>
    ` : ""}
    ${receiptView === "history" ? `
      <div class="card receipt-wide">
        <h2>입고내역</h2>
        <div class="receipt-history-tabs">
          <button class="receipt-history-tab ${receiptHistoryType === "nonpay" ? "active" : ""}" type="button" data-receipt-history-type="nonpay">비급여</button>
          <button class="receipt-history-tab ${receiptHistoryType === "purchase" ? "active" : ""}" type="button" data-receipt-history-type="purchase">구매재료</button>
          <button class="receipt-history-tab ${receiptHistoryType === "medication" ? "active" : ""}" type="button" data-receipt-history-type="medication">약물</button>
          <button class="receipt-history-tab ${receiptHistoryType === "landing" ? "active" : ""}" type="button" data-receipt-history-type="landing">랜딩</button>
          <button class="receipt-history-tab ${receiptHistoryType === "loan" ? "active" : ""}" type="button" data-receipt-history-type="loan">타부서 대여</button>
        </div>
        ${receiptHistoryFiltersHtml("receiptTabHistory")}
        <div id="receiptTabHistoryList">${renderReceiptHistoryList("", "", "", receiptHistoryType)}</div>
      </div>
    ` : ""}
  </section>
`;
};

const setReceiptQuickRange = (prefix, days) => {
  const end = new Date();
  const start = new Date();
  start.setDate(end.getDate() - (Number(days) - 1));
  const toInputDate = (date) => {
    const next = new Date(date);
    next.setMinutes(next.getMinutes() - next.getTimezoneOffset());
    return next.toISOString().slice(0, 10);
  };
  document.getElementById(`${prefix}Start`).value = toInputDate(start);
  document.getElementById(`${prefix}End`).value = toInputDate(end);
};

const updateReceiptRecord = async (receiptId, values) => {
  if (!canManageReceipts()) {
    alert("입고이력 수정은 관리자와 책임사용자만 가능합니다.");
    return false;
  }
  const receipt = state.receipts.find((item) => sameId(item.id, receiptId));
  if (!receipt) return false;
  const product = receiptProduct(receipt);
  const patch = {
    qty: Math.max(1, num(values.qty)),
    date: values.date || receiptDateValue(receipt) || today(),
    productName: product?.name || receipt.productName || "",
    memo: values.memo || "",
    updatedAt: new Date().toISOString(),
    ...auditUpdateFields()
  };
  // 최신 서버 상태의 해당 입고건에 동일 수정을 덧입힌다(동시 추가분 보존).
  const applyReceiptEdit = (s) => {
    const target = s.receipts.find((item) => sameId(item.id, receiptId));
    if (!target) throw new Error('입고이력이 다른 사용자에 의해 삭제되었습니다.');
    Object.assign(target, patch);
    if (target.type === 'purchase' && Number(target.unitsPerOrder) > 0) target.orderQty = patch.qty / Number(target.unitsPerOrder);
  };
  Object.assign(receipt, patch);
  reconcileProductStocks();
  render();
  await saveState("입고이력 수정 완료", { apply: applyReceiptEdit });
  return true;
};

const deleteReceiptRecord = async (receiptId) => {
  if (!canManageReceipts()) {
    alert("입고이력 삭제는 관리자와 책임사용자만 가능합니다.");
    return false;
  }
  const receipt = state.receipts.find((item) => sameId(item.id, receiptId));
  if (!receipt || !confirm("입고이력을 삭제하고 현재고를 다시 계산할까요?")) return false;
  const applyReceiptDelete = (s) => {
    s.receipts = s.receipts.filter((item) => !sameId(item.id, receiptId));
  };
  applyReceiptDelete(state);
  reconcileProductStocks();
  render();
  await saveState("입고이력 삭제 완료", { apply: applyReceiptDelete });
  return true;
};

const bindReceiptHistoryControls = (prefix, listId) => {
  const startInput = document.getElementById(`${prefix}Start`);
  const endInput = document.getElementById(`${prefix}End`);
  const searchInput = document.getElementById(`${prefix}Search`);
  const productMenu = document.getElementById(`${prefix}ProductMenu`);
  const list = document.getElementById(listId);
  if (!startInput || !endInput || !searchInput || !list) return;
  const updateList = () => {
    list.innerHTML = renderReceiptHistoryList(startInput.value, endInput.value, searchInput.value, receiptHistoryType);
  };
  const closeProductMenu = () => {
    if (productMenu) productMenu.hidden = true;
  };
  const renderProductMenu = () => {
    if (!productMenu) return;
    const query = normalizedName(searchInput.value);
    const products = state.products
      .filter(product => product.active !== false)
      .sort(byName)
      .filter((product) => !isVendorManagedProduct?.(product))
      .filter((product) => !query || normalizedName(product.name).includes(query))
      .slice(0, 20);
    if (!products.length) {
      closeProductMenu();
      return;
    }
    productMenu.innerHTML = products.map((product) => `
      <button class="receipt-search-option" type="button" data-receipt-product-suggestion="${escapeHtml(product.name)}">
        ${escapeHtml(product.name)}
      </button>
    `).join("");
    productMenu.hidden = false;
  };
  [startInput, endInput, searchInput].forEach((input) => {
    input.addEventListener("input", updateList);
    input.addEventListener("change", updateList);
  });
  searchInput.addEventListener("focus", renderProductMenu);
  searchInput.addEventListener("input", renderProductMenu);
  searchInput.addEventListener("blur", () => setTimeout(closeProductMenu, 120));
  productMenu?.addEventListener("mousedown", (event) => event.preventDefault());
  productMenu?.addEventListener("click", (event) => {
    const button = event.target.closest("[data-receipt-product-suggestion]");
    if (!button) return;
    searchInput.value = button.dataset.receiptProductSuggestion || "";
    closeProductMenu();
    updateList();
  });
  app.querySelectorAll(`[data-receipt-prefix="${prefix}"][data-receipt-quick]`).forEach((button) => {
    button.addEventListener("click", () => {
      setReceiptQuickRange(prefix, button.dataset.receiptQuick);
      updateList();
    });
  });
  app.querySelector(`[data-receipt-prefix="${prefix}"][data-receipt-reset]`)?.addEventListener("click", () => {
    startInput.value = "";
    endInput.value = "";
    searchInput.value = "";
    updateList();
  });
  app.querySelectorAll("[data-export-receipt-history]").forEach((button) => {
    button.addEventListener("click", () => exportReceiptHistory(startInput.value, endInput.value, searchInput.value, receiptHistoryType));
  });
  app.querySelectorAll("[data-receipt-history-type]").forEach((button) => {
    button.addEventListener("click", () => {
      receiptHistoryType = button.dataset.receiptHistoryType || "nonpay";
      app.querySelectorAll("[data-receipt-history-type]").forEach((item) => {
        item.classList.toggle("active", item.dataset.receiptHistoryType === receiptHistoryType);
      });
      updateList();
    });
  });
  list.addEventListener("click", async (event) => {
    const editButton = event.target.closest("[data-edit-receipt]");
    if (editButton) {
      list.querySelector(`[data-edit-receipt-form="${CSS.escape(editButton.dataset.editReceipt)}"]`)?.toggleAttribute("hidden");
      return;
    }
    const cancelButton = event.target.closest("[data-cancel-edit-receipt]");
    if (cancelButton) {
      list.querySelector(`[data-edit-receipt-form="${CSS.escape(cancelButton.dataset.cancelEditReceipt)}"]`)?.setAttribute("hidden", "");
      return;
    }
    const deleteButton = event.target.closest("[data-delete-receipt]");
    if (deleteButton) await deleteReceiptRecord(deleteButton.dataset.deleteReceipt);
  });
  list.addEventListener("submit", async (event) => {
    const form = event.target.closest("[data-edit-receipt-form]");
    if (!form) return;
    event.preventDefault();
    await updateReceiptRecord(form.dataset.editReceiptForm, {
      date: form.querySelector("[data-receipt-edit-date]")?.value || "",
      qty: form.querySelector("[data-receipt-edit-qty]")?.value || "1",
      memo: form.querySelector("[data-receipt-edit-memo]")?.value.trim() || ""
    });
  });
};

const bindReceipts = () => {
  document.getElementById('purchaseReceiptProduct')?.addEventListener('change', (event) => {
    const p = productById(event.target.value);
    document.getElementById('purchaseReceiptUnit').textContent = p && window.ORPurchase.factor(p) ? `입고 1 ${p.orderUnit} = 재고 ${p.unitsPerOrder} ${p.stockUnit}. ${window.ORPurchase.stockText(p)}` : '구매주문 화면에서 신청 단위를 먼저 연결해 주세요.';
  });
  app.querySelectorAll("[data-receipt-view]").forEach((button) => {
    button.addEventListener("click", () => {
      context.setCurrentReceiptView(button.dataset.receiptView);
      render();
    });
  });
  document.getElementById("nonpayReceiptForm")?.addEventListener("submit", async (event) => {
    event.preventDefault();
    if (!canRegisterNonpayReceipts()) {
      alert("비급여 입고 등록은 관리자, 책임사용자, 입고담당자만 가능합니다.");
      return;
    }
    const productId = document.getElementById("nonpayReceiptProduct").value;
    const date = document.getElementById("nonpayReceiptDate")?.value || today();
    const qty = Math.max(1, num(document.getElementById("nonpayReceiptQty").value));
    const memo = document.getElementById("nonpayReceiptMemo")?.value.trim() || "";
    const product = productById(productId);
    if (!product) return;
    product.stock = num(product.stock) + qty;
    state.receipts.push({ id: uid(), type: "nonpay", productId, productName: product.name, qty, date, memo, createdAt: new Date().toISOString(), ...auditCreateFields() });
    render();
    await saveState();
  });
  document.getElementById("purchaseReceiptForm")?.addEventListener("submit", async (event) => {
    event.preventDefault();
    if (!canRegisterNonpayReceipts()) {
      alert("구매재료 입고 등록은 관리자, 책임사용자, 입고담당자만 가능합니다.");
      return;
    }
    const productId = document.getElementById("purchaseReceiptProduct").value;
    const product = productById(productId);
    if (!product || !(product.category === "약물" || window.ORPurchase.isPurchase(product))) return;
    const orderQty = Number(document.getElementById("purchaseReceiptQty").value);
    const unitsPerOrder = window.ORPurchase.factor(product);
    if (!unitsPerOrder || !Number.isSafeInteger(orderQty) || orderQty < 1) return alert('신청 단위와 입고 수량을 확인해 주세요.');
    const qty = orderQty * unitsPerOrder;
    if (!Number.isSafeInteger(qty)) return alert('입고 수량이 너무 큽니다.');
    const date = document.getElementById("purchaseReceiptDate")?.value || today();
    const memo = document.getElementById("purchaseReceiptMemo")?.value.trim() || "";
    const receipt = { id: uid(), type: "purchase", productId, productName: product.name, orderCode: product.orderCode || "", category: product.category, qty, orderQty, orderUnit: product.orderUnit, stockUnit: product.stockUnit, unitsPerOrder, date, memo, createdAt: new Date().toISOString(), ...auditCreateFields() };
    const button = event.submitter;
    button.disabled = true;
    try {
      const saved = await saveState(product.category === "약물" ? '약물 입고 저장 완료' : '구매재료 입고 저장 완료', { apply: s => {
        if (!s.products.some(p => p.id === productId && p.active !== false)) throw new Error('제품이 삭제되었습니다.');
        if (!s.receipts.some(r => r.id === receipt.id)) s.receipts.push(receipt);
      }});
      if (saved) render();
    } finally { button.disabled = false; }
  });
  document.getElementById("departmentLoanForm")?.addEventListener("submit", async (event) => {
    event.preventDefault();
    if (!canRegisterNonpayReceipts()) {
      alert("타부서 대여 등록은 관리자, 책임사용자, 입고담당자만 가능합니다.");
      return;
    }
    const productId = document.getElementById("loanProduct").value;
    const qty = Math.max(1, num(document.getElementById("loanQty").value));
    const date = document.getElementById("loanDate").value || today();
    const loanDepartment = document.getElementById("loanDepartment")?.value.trim() || "";
    const memo = document.getElementById("loanMemo")?.value.trim() || "";
    const product = productById(productId);
    if (!product) return;
    if (num(product.stock) < qty && !confirm(`현재고가 ${num(product.stock)}개입니다. 그래도 ${qty}개 대여로 저장할까요?`)) return;
    product.stock = Math.max(0, num(product.stock) - qty);
    state.receipts.push({
      id: uid(),
      type: "loan",
      productId,
      productName: product.name,
      qty,
      date,
      loanDepartment,
      memo,
      createdAt: new Date().toISOString(),
      ...auditCreateFields()
    });
    reconcileProductStocks();
    render();
    // 대여도 receipt 추가(push)이므로 병합 경로로 안전하게 저장한다.
    await saveState("타부서 대여 저장 완료");
  });
  document.getElementById("landingCarryoverReceiptForm")?.addEventListener("submit", async (event) => {
    event.preventDefault();
    if (!canManageLandingReceipts()) {
      alert("이월 랜딩 입고 등록은 관리자와 책임사용자만 가능합니다.");
      return;
    }
    const productId = document.getElementById("landingCarryoverProduct").value;
    const qty = Math.max(1, num(document.getElementById("landingCarryoverQty").value));
    const memo = document.getElementById("landingCarryoverMemo")?.value.trim() || "프로그램 시작 전 사용분 보충";
    const product = productById(productId);
    if (!product) return;
    product.stock = num(product.stock) + qty;
    state.receipts.push({
      id: uid(),
      type: "landingCarryover",
      productId,
      productName: product.name,
      qty,
      date: today(),
      memo,
      company: product.company || "",
      subcategory: product.subcategory || "",
      category: product.category || "",
      createdAt: new Date().toISOString(),
      ...auditCreateFields()
    });
    render();
    await saveState("이월 랜딩 입고 저장 완료");
  });
  const receiveLandingLine = async (usageId, productId) => {
    if (!canManageLandingReceipts()) {
      alert("랜딩 입고 확인은 관리자와 책임사용자만 가능합니다.");
      return;
    }
    const usage = state.usages.find((item) => item.id === usageId);
    const product = productById(productId);
    if (!usage || !product) return;
    const exists = state.receipts.some((item) => item.type === "landing" && item.usageId === usageId && item.productId === productId);
    if (exists) return;
    const line = landingUsageLines(true).find((item) => item.usage.id === usageId && item.product.id === productId);
    const qty = Math.max(1, num(line?.qty));
    product.stock = num(product.stock) + qty;
    state.receipts.push({
      id: uid(),
      type: "landing",
      usageId,
      productId,
      productName: product.name,
      qty,
      date: today(),
      usageDate: usage.date,
      caseNo: `${String(usage.caseRoom || "").trim()}-${String(usage.caseOrder || "").trim()}`,
      company: product.company || "",
      subcategory: product.subcategory || "",
      createdAt: new Date().toISOString(),
      ...auditCreateFields()
    });
  };
  app.querySelectorAll("[data-receive-landing]").forEach((button) => {
    button.addEventListener("click", async () => {
      const [usageId, productId] = button.dataset.receiveLanding.split("::");
      captureLandingBoardOpenState?.();
      await receiveLandingLine(usageId, productId);
      render();
      await saveState();
    });
  });
  app.querySelectorAll("[data-receive-company]").forEach((button) => {
    button.addEventListener("click", async () => {
      const company = button.dataset.receiveCompany;
      captureLandingBoardOpenState?.();
      const lines = landingUsageLines(false).filter((line) => (line.product.company || "업체 없음") === company);
      lines.forEach((line) => {
        const product = line.product;
        const qty = Math.max(1, num(line.qty));
        product.stock = num(product.stock) + qty;
        state.receipts.push({
          id: uid(),
          type: "landing",
          usageId: line.usage.id,
          productId: product.id,
          productName: product.name,
          qty,
          date: today(),
          usageDate: line.usage.date,
          caseNo: `${String(line.usage.caseRoom || "").trim()}-${String(line.usage.caseOrder || "").trim()}`,
          company: product.company || "",
          subcategory: product.subcategory || "",
          createdAt: new Date().toISOString(),
          ...auditCreateFields()
        });
      });
      render();
      await saveState();
    });
  });
  bindReceiptHistoryControls("receiptTabHistory", "receiptTabHistoryList");
};



    return {
      renderReceipts,
      bindReceipts
    };
  };
})();
