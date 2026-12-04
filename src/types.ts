export interface ScriptBrief {
  id: string;
  title: string;
  createdAt: string;
  views: number;
  antiScrapeEnabled: boolean;
  blockBrowsers: boolean;
  hasPassword: boolean;
  customHeaderRequired?: string;
  allowedPlaceIds?: string[];
}

export interface ScriptFull {
  id: string;
  title: string;
  code: string;
  createdAt: string;
  views: number;
  antiScrapeEnabled: boolean;
  blockBrowsers: boolean;
  customHeaderRequired: string;
  hasPassword: boolean;
  allowedPlaceIds?: string[];
}

export interface UserSession {
  isAdmin: boolean;
  role: "admin";
}
