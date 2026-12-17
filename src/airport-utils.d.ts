// The package has types but does not list them in its "exports"
declare module 'airport-utils' {
  /** Throws when the code is not a known airport */
  export function getAirportInfo(iata: string): unknown;
}
