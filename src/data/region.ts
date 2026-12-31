import type { ProxyNode, SubscriptionSource } from '../types/proxy';

export type NodeRegion = ProxyNode['region'];

const EUROPE = ['de','germany','fr','france','gb','uk','united kingdom','nl','netherlands','pl','poland','se','sweden','it','italy','es','spain','tr','turkey','türkiye','ru','russia','ua','ukraine','cz','czechia','czech republic','fi','finland','no','norway','dk','denmark','at','austria','ch','switzerland','be','belgium','ie','ireland','pt','portugal','gr','greece','ro','romania','hu','hungary','bg','bulgaria','hr','croatia','sk','slovakia','si','slovenia','lt','lithuania','lv','latvia','ee','estonia','is','iceland','lu','luxembourg','mt','malta','cy','cyprus','al','albania','rs','serbia','ba','bosnia and herzegovina','me','montenegro','mk','north macedonia','md','moldova','by','belarus'];
const MIDDLE_EAST = ['ae','united arab emirates','ir','iran','iran (islamic republic of)','qa','qatar','om','oman','kw','kuwait','bh','bahrain','jo','jordan','iq','iraq','il','israel','sa','saudi arabia','eg','egypt','lb','lebanon','ps','palestine','sy','syria','ye','yemen'];
const ASIA = ['cn','china','jp','japan','kr','south korea','korea','sg','singapore','in','india','hk','hong kong','tw','taiwan','th','thailand','my','malaysia','id','indonesia','vn','vietnam','ph','philippines','pk','pakistan','bd','bangladesh','lk','sri lanka','np','nepal','kz','kazakhstan','uz','uzbekistan','ge','georgia','am','armenia','az','azerbaijan','mn','mongolia','kh','cambodia','mm','myanmar','la','laos','bn','brunei','au','australia','nz','new zealand','za','south africa'];
const NORTH_AMERICA = ['us','usa','united states','ca','canada','br','brazil','mx','mexico','ar','argentina','cl','chile','co','colombia','pe','peru'];

export function regionFromCountry(country?: string | null): NodeRegion {
  const c = (country ?? '').trim().toLowerCase();
  if (EUROPE.includes(c)) return 'Europe';
  if (MIDDLE_EAST.includes(c)) return 'Middle East';
  if (ASIA.includes(c)) return 'Asia';
  if (NORTH_AMERICA.includes(c)) return 'North America';
  return 'Other';
}

const clean = (v?: string | null) => {
  const s = (v ?? '').trim();
  return s ? s : null;
};

/** Effective country: profile manual > subscription manual > auto-detected exit country. */
export function effectiveCountry(node: ProxyNode, subscriptions: SubscriptionSource[] = []): string | null {
  const sub = node.subscriptionId
    ? subscriptions.find((s) => s.id === node.subscriptionId)
    : undefined;
  return clean(node.manualCountry) ?? clean(sub?.manualCountry) ?? clean(node.detectedCountry) ?? clean(node.country);
}

export function effectiveRegion(node: ProxyNode, subscriptions: SubscriptionSource[] = []): NodeRegion {
  return node.manualRegion ?? regionFromCountry(effectiveCountry(node, subscriptions));
}

export function countrySource(node: ProxyNode, subscriptions: SubscriptionSource[] = []): 'manual' | 'subscription' | 'auto' | null {
  if (clean(node.manualCountry)) return 'manual';
  const sub = node.subscriptionId ? subscriptions.find((s) => s.id === node.subscriptionId) : undefined;
  if (clean(sub?.manualCountry)) return 'subscription';
  if (clean(node.detectedCountry)) return 'auto';
  return null;
}

/** Subscription country label: manual wins; else the single detected
 *  country, "Mixed" when profiles exit in several, else null. */
export function subscriptionCountry(sub: SubscriptionSource, nodes: ProxyNode[]): string | null {
  if (clean(sub.manualCountry)) return clean(sub.manualCountry);
  const detected = [...new Set(nodes.filter((n) => n.subscriptionId === sub.id).map((n) => clean(n.detectedCountry)).filter(Boolean))];
  if (detected.length === 1) return detected[0];
  if (detected.length > 1) return 'Mixed';
  return null;
}

export const COUNTRY_SUGGESTIONS = [
  'Germany','Finland','Netherlands','France','United Kingdom','Sweden','Poland','Turkey','Russia','Ukraine','Czechia','Austria','Switzerland','Spain','Italy','Ireland','Romania','Bulgaria','Lithuania','Latvia','Estonia','Norway','Denmark','Belgium','Portugal','Greece','Hungary',
  'United Arab Emirates','Iran','Qatar','Oman','Kuwait','Bahrain','Jordan','Iraq','Israel','Saudi Arabia','Egypt',
  'Singapore','Japan','South Korea','Hong Kong','Taiwan','India','Thailand','Malaysia','Indonesia','Vietnam','Philippines','China','Kazakhstan','Georgia','Armenia','Azerbaijan',
  'United States','Canada','Brazil','Mexico','Argentina','Chile','Australia','New Zealand','South Africa',
];
