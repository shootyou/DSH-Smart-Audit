const FREQUENCIES = new Set(['hourly', 'every6h', 'every12h', 'daily', 'weekly'])
const PROFILES = new Set(['quick', 'standard', 'full'])
const TIME_RE = /^([01]\d|2[0-3]):([0-5]\d)$/

export function defaultSchedule() {
  return {
    enabled: false,
    frequency: 'daily',
    time: '03:30',
    weekday: 1,
    profile: 'standard',
    lastRunAt: null,
    lastJobId: null,
  }
}

export function normalizeSchedule(input = {}) {
  const frequency = FREQUENCIES.has(input.frequency) ? input.frequency : 'daily'
  const providerProfile = PROFILES.has(input.profile) ? input.profile : 'standard'
  const time = typeof input.time === 'string' && TIME_RE.test(input.time) ? input.time : '03:30'
  const weekday = Number.isInteger(input.weekday) && input.weekday >= 0 && input.weekday <= 6 ? input.weekday : 1
  return {
    enabled: input.enabled === true,
    frequency,
    profile: providerProfile === 'quick' ? 'standard' : providerProfile,
    time,
    weekday,
  }
}

function atLocal(date, hours, minutes) {
  const d = new Date(date)
  d.setHours(hours, minutes, 0, 0)
  return d
}

/**
 * Compute the next local-clock occurrence strictly after `from`.
 * DSH runs on the user's machine, so schedules follow the Mac's local timezone.
 */
export function computeNextRun(schedule, from = new Date()) {
  if (!schedule || schedule.enabled !== true) return null
  const base = new Date(from)
  if (Number.isNaN(base.getTime())) throw new Error('Invalid schedule baseline')
  const [hh, mm] = (TIME_RE.test(schedule.time) ? schedule.time : '03:30').split(':').map(Number)

  if (schedule.frequency === 'hourly') {
    const candidate = new Date(base)
    candidate.setMinutes(0, 0, 0)
    if (candidate.getTime() <= base.getTime()) candidate.setHours(candidate.getHours() + 1)
    return candidate.toISOString()
  }

  if (schedule.frequency === 'every6h' || schedule.frequency === 'every12h') {
    const step = schedule.frequency === 'every6h' ? 6 : 12
    const candidate = new Date(base)
    candidate.setHours(Math.floor(base.getHours() / step) * step, 0, 0, 0)
    while (candidate.getTime() <= base.getTime()) candidate.setHours(candidate.getHours() + step)
    return candidate.toISOString()
  }

  if (schedule.frequency === 'weekly') {
    const targetWeekday = Number.isInteger(schedule.weekday) ? schedule.weekday : 1
    for (let addDays = 0; addDays <= 14; addDays += 1) {
      const candidate = atLocal(base, hh, mm)
      candidate.setDate(base.getDate() + addDays)
      if (candidate.getDay() === targetWeekday && candidate.getTime() > base.getTime()) return candidate.toISOString()
    }
    return null
  }

  for (let addDays = 0; addDays <= 2; addDays += 1) {
    const candidate = atLocal(base, hh, mm)
    candidate.setDate(base.getDate() + addDays)
    if (candidate.getTime() > base.getTime()) return candidate.toISOString()
  }
  return null
}

export function isScheduleFrequency(value) {
  return FREQUENCIES.has(value)
}

export function isScanProfile(value) {
  return PROFILES.has(value)
}

export function profileSteps(profile) {
  if (profile === 'quick') return ['facts']
  if (profile === 'full') return ['facts', 'login', 'web', 'baseline', 'vuln', 'malware']
  if (profile === 'standard') return ['facts', 'login', 'web', 'baseline', 'vuln']
  return ['facts']
}

export function profileLabel(profile) {
  if (profile === 'quick') return '快速巡检'
  if (profile === 'full') return '深度巡检'
  return '标准巡检'
}
