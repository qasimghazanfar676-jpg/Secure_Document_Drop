"use strict";

const purpose = document.getElementById("purpose");
const customGroup = document.getElementById("custom-purpose-group");
const customPurpose = document.getElementById("custom_purpose");

function updateCustomPurpose() {
    const isCustom = purpose.value === "Other";
    customGroup.hidden = !isCustom;
    customPurpose.disabled = !isCustom;
    customPurpose.required = isCustom;
}

purpose.addEventListener("change", updateCustomPurpose);
updateCustomPurpose();
