// A durable local reservation precedes the exact remote claim. The only
// remote payload is the qualified task revision and an opaque operation ID.
function resolve(user, id, outcome) {
  if (outcome !== 'claimed' && outcome !== 'refused')
    return { state: 'unknown' }
  return user.ledger.settleAward(id, outcome)
}

export async function award(user, offer) {
  if (!user.offers.active(offer)) return { state: 'expired' }
  if (user.authorized(offer.task) !== true) return { state: 'forbidden' }
  if (user.approved(offer) !== true) return { state: 'consent' }
  const { task, id, start, end, expires } = offer
  const slot = {
    start,
    end,
    project: JSON.stringify([task.origin, task.project]),
  }
  const result = user.ledger.beginAward(id, slot, task, expires)
  if (result.state === 'unknown') return recover(user, id)
  if (result.state !== 'reserved') return result
  if (!user.offers.active(offer) || user.authorized(task) !== true) {
    return resolve(user, id, 'refused')
  }
  try {
    return resolve(
      user,
      id,
      await user.service.claim({ task, operation: result.operation }),
    )
  } catch {
    return { state: 'unknown' }
  }
}

export async function recover(user, id) {
  const pending = user.ledger.award(id)
  if (!pending || user.authorized(pending.task) !== true)
    return { state: 'forbidden' }
  if (pending.state !== 'unknown') return { state: pending.state }
  try {
    const request = { task: pending.task, operation: pending.operation }
    const status = await user.service.lookup(request)
    // A fence atomically returns the committed outcome or prevents any late commit.
    if (
      status === 'unknown' &&
      user.service.fence &&
      user.authorized(pending.task) === true
    )
      return resolve(user, id, await user.service.fence(request))
    return resolve(user, id, status)
  } catch {
    return { state: 'unknown' }
  }
}

export async function recoverPending(user) {
  const outcomes = []
  for (const id of user.ledger.pendingAwards())
    outcomes.push(await recover(user, id))
  return outcomes
}
