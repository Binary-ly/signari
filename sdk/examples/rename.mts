import { SignariAdmin, SignariAdminError } from "@signari/admin"

const { SIGNARI_ADMIN_URL, GROUP_TOKEN, GROUP_ID } = process.env
if (!SIGNARI_ADMIN_URL || !GROUP_TOKEN || !GROUP_ID) {
  throw new Error("Set SIGNARI_ADMIN_URL, GROUP_TOKEN and GROUP_ID.")
}

const c = new SignariAdmin(SIGNARI_ADMIN_URL, GROUP_TOKEN)
const { version } = await c.getGroupsGroupID(GROUP_ID)
try {
  await c.patchGroupsGroupID(GROUP_ID, { display_name: "Platform" }, { ifMatch: version })
  console.log("Renamed the group to Platform.")
} catch (error) {
  if (error instanceof SignariAdminError && error.isConflict) {
    throw new Error("The configuration changed. Read the group again before editing.")
  }
  throw error
}
