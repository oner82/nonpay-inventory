// 확인된 수술실 약물만 등록한다. 기존 제품·수량·과거 기록은 수정하지 않는다.
(() => {
  const clone = value => JSON.parse(JSON.stringify(value));
  const equal = (a, b) => window.ORStorageV2.equal(a, b);
  const normalize = name => String(name || '').normalize('NFKC').toLowerCase().replace(/[^a-z0-9가-힣]+/g, '');
  function apply(state, rows, actor, at) {
    if (actor?.role !== 'admin') throw Error('관리자만 약물 연결을 등록할 수 있습니다.');
    if (!Array.isArray(rows) || !rows.length || rows.length > 100) throw Error('약물 등록 목록을 확인해 주세요.');
    const next = clone(state), seen = new Set(), created = [], settings = [];
    for (const row of rows) {
      const {id, name, prescriptionCode, billingCode, material} = row;
      if (!id || !name?.trim() || name.length > 250 || /[\r\n\t]/.test(name) ||
          ![prescriptionCode, billingCode].every(code => /^[A-Za-z0-9][A-Za-z0-9._-]{0,39}$/.test(code)) ||
          row.unitsPerBilledQuantity !== 1 || !material || seen.has(id)) throw Error('약물 식별정보·1개 단위를 확인해 주세요.');
      seen.add(id);
      let product = next.products.find(p => p.id === id);
      if (row.expectedProduct) {
        if (!product || !equal(window.ORCatalogLinks.identity(product), row.expectedProduct)) throw Error('기존 약물 제품 정보가 변경되었습니다: ' + prescriptionCode);
      } else {
        const identity = {name, category:'약물', medicationCode:prescriptionCode, billingCode, stockUnit:'EA', orderUnit:'EA', unitsPerOrder:1};
        if (product && !Object.entries(identity).every(([k, v]) => product[k] === v)) throw Error('약물 등록 정보가 변경되었습니다: ' + prescriptionCode);
        if (!product) {
          if (next.products.some(p => p.medicationCode === prescriptionCode || normalize(p.name) === normalize(name))) throw Error('기존 제품을 먼저 연결해 주세요: ' + name);
          product = {id, ...identity, stock:0, baseStock:0, stockConfirmed:false, warningStock:0, company:'', landingQty:0,
            createdAt:at, createdBy:clone(actor), updatedAt:at, updatedBy:clone(actor)};
          next.products.push(product); created.push(id);
        }
      }
      if (product.active === false || !window.OROcs.supportedProduct(product)) throw Error('연결할 수 없는 약물 제품입니다.');
      const base = (window.ORPrescriptionPatterns?.materialCatalog || []).find(m => m.name === material.name);
      const settingId = material.custom ? 'prescription-custom:medication-' + prescriptionCode : 'prescription-base:' + normalize(material.name);
      if (material.id !== settingId || !material.name?.trim() || !['약물','비급여'].includes(material.group) || !material.custom && !base) throw Error('약물 표시 목록 식별정보를 확인해 주세요.');
      const patch = {id:material.id, name:material.name, custom:!!material.custom, code:prescriptionCode,
        group:material.group, section:'약물', linkedProductId:id, inventoryMode:'', active:true,
        aliases:[...new Set([name, ...(material.aliases || [])])], sortOrder:material.sortOrder};
      if (!Number.isFinite(patch.sortOrder) || patch.aliases.some(n => typeof n !== 'string' || !n.trim() || n.length > 250 || /[\r\n\t]/.test(n))) throw Error('약물 표시 명칭·순서를 확인해 주세요.');
      const records = next.prescriptionMaterialSettings || (next.prescriptionMaterialSettings = []);
      const current = records.find(m => m.id === material.id);
      if (current && Object.entries(patch).every(([k,v]) => equal(current[k],v))) continue;
      if (!equal(current || null, material.expected || null)) throw Error('약물 표시 설정이 변경되었습니다: ' + prescriptionCode);
      const updated = {...current, ...patch, updatedAt:at, updatedBy:clone(actor)};
      if (current) records[records.indexOf(current)] = updated; else records.push(updated);
      settings.push(material.id);
    }
    return {state:next, created, settings};
  }
  window.ORMedications = {apply};
})();
