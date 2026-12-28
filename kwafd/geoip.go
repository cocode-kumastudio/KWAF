package main

import (
	"net"
	"strings"
	"sync"

	"github.com/oschwald/maxminddb-golang"
)

const GeoMMDBPath = "/www/server/kwaf/geoip/dbip-city-lite.mmdb"

type GeoInfo struct {
	CountryCode string  `json:"cc"`
	Country     string  `json:"country"`
	Sub         string  `json:"sub,omitempty"`
	City        string  `json:"city,omitempty"`
	Label       string  `json:"loc"`
	Short       string  `json:"short"`
	Lat         float64 `json:"lat"`
	Lon         float64 `json:"lon"`
}

type GeoLocator struct {
	mu     sync.RWMutex
	reader *maxminddb.Reader
	cache  map[string]*GeoInfo
}

type mmdbCityRecord struct {
	Country struct {
		ISOCode string            `maxminddb:"iso_code"`
		Names   map[string]string `maxminddb:"names"`
	} `maxminddb:"country"`
	Subdivisions []struct {
		ISOCode string            `maxminddb:"iso_code"`
		Names   map[string]string `maxminddb:"names"`
	} `maxminddb:"subdivisions"`
	City struct {
		Names map[string]string `maxminddb:"names"`
	} `maxminddb:"city"`
	Location struct {
		Latitude  float64 `maxminddb:"latitude"`
		Longitude float64 `maxminddb:"longitude"`
	} `maxminddb:"location"`
}

func NewGeoLocator(path string) *GeoLocator {
	g := &GeoLocator{cache: map[string]*GeoInfo{}}
	r, err := maxminddb.Open(path)
	if err != nil {
		return g
	}
	g.reader = r
	return g
}

func (g *GeoLocator) Ready() bool {
	return g != nil && g.reader != nil
}

var countryOverridesCN = map[string]string{
	"HK": "中国香港",
	"MO": "中国澳门",
	"TW": "中国台湾",
	"CN": "中国",
	"US": "美国",
	"GB": "英国",
	"KR": "韩国",
	"KP": "朝鲜",
	"RU": "俄罗斯",
	"DE": "德国",
	"FR": "法国",
	"JP": "日本",
	"SG": "新加坡",
	"MY": "马来西亚",
	"IN": "印度",
	"BR": "巴西",
	"CA": "加拿大",
	"AU": "澳大利亚",
	"NL": "荷兰",
	"VN": "越南",
	"TH": "泰国",
	"ID": "印度尼西亚",
	"PH": "菲律宾",
	"TR": "土耳其",
	"IR": "伊朗",
	"UA": "乌克兰",
	"PL": "波兰",
	"IT": "意大利",
	"ES": "西班牙",
	"SE": "瑞典",
	"CH": "瑞士",
	"AT": "奥地利",
	"BE": "比利时",
	"IE": "爱尔兰",
	"DK": "丹麦",
	"NO": "挪威",
	"FI": "芬兰",
	"PT": "葡萄牙",
	"CZ": "捷克",
	"RO": "罗马尼亚",
	"BG": "保加利亚",
	"HU": "匈牙利",
	"GR": "希腊",
	"MX": "墨西哥",
	"AR": "阿根廷",
	"CL": "智利",
	"CO": "哥伦比亚",
	"PE": "秘鲁",
	"NZ": "新西兰",
	"ZA": "南非",
	"EG": "埃及",
	"PK": "巴基斯坦",
	"BD": "孟加拉国",
	"LK": "斯里兰卡",
	"NP": "尼泊尔",
	"MM": "缅甸",
	"KH": "柬埔寨",
	"LA": "老挝",
	"KZ": "哈萨克斯坦",
	"UZ": "乌兹别克斯坦",
	"IL": "以色列",
	"SA": "沙特阿拉伯",
	"AE": "阿联酋",
	"QA": "卡塔尔",
	"KW": "科威特",
	"NG": "尼日利亚",
	"KE": "肯尼亚",
	"GH": "加纳",
	"TZ": "坦桑尼亚",
}

var subOverridesCN = map[string]string{
	"Beijing": "北京", "Tianjin": "天津", "Hebei": "河北", "Shanxi": "山西", "Shanxi Sheng": "山西",
	"Inner Mongolia": "内蒙古", "Nei Mongol": "内蒙古", "Liaoning": "辽宁", "Jilin": "吉林",
	"Heilongjiang": "黑龙江", "Shanghai": "上海", "Jiangsu": "江苏", "Zhejiang": "浙江", "Anhui": "安徽",
	"Fujian": "福建", "Jiangxi": "江西", "Shandong": "山东", "Henan": "河南", "Hubei": "湖北",
	"Hunan": "湖南", "Guangdong": "广东", "Guangxi": "广西", "Guangxi Zhuangzu Zizhiqu": "广西",
	"Hainan": "海南", "Chongqing": "重庆", "Sichuan": "四川", "Guizhou": "贵州", "Yunnan": "云南",
	"Tibet": "西藏", "Xizang": "西藏", "Shaanxi": "陕西", "Gansu": "甘肃", "Qinghai": "青海",
	"Ningxia": "宁夏", "Ningxia Huizu Zizhiqu": "宁夏", "Xinjiang": "新疆", "Xinjiang Uygur Zizhiqu": "新疆",
	"Hong Kong": "中国香港", "Macao": "中国澳门", "Macau": "中国澳门", "Taiwan": "中国台湾",
	"California": "加州", "Texas": "德州", "New York": "纽约州", "Florida": "佛州",
	"Illinois": "伊利诺伊州", "Virginia": "弗吉尼亚州", "Georgia": "佐治亚州", "Washington": "华盛顿州",
	"New Jersey": "新泽西州", "Pennsylvania": "宾州", "Ohio": "俄亥俄州", "Michigan": "密歇根州",
	"North Carolina": "北卡罗来纳州", "South Carolina": "南卡罗来纳州", "Massachusetts": "马萨诸塞州",
	"Arizona": "亚利桑那州", "Colorado": "科罗拉多州", "Oregon": "俄勒冈州", "Nevada": "内华达州",
	"Missouri": "密苏里州", "Indiana": "印第安纳州", "Tennessee": "田纳西州", "Maryland": "马里兰州",
	"Wisconsin": "威斯康星州", "Minnesota": "明尼苏达州", "Connecticut": "康涅狄格州", "Alabama": "阿拉巴马州",
	"Louisiana": "路易斯安那州", "Kentucky": "肯塔基州", "Oklahoma": "俄克拉荷马州", "Iowa": "爱荷华州",
	"Kansas": "堪萨斯州", "Utah": "犹他州", "Nebraska": "内布拉斯加州", "Arkansas": "阿肯色州",
	"Mississippi": "密西西比州", "New Mexico": "新墨西哥州", "West Virginia": "西弗吉尼亚州",
	"Idaho": "爱达荷州", "Hawaii": "夏威夷州", "New Hampshire": "新罕布什尔州", "Maine": "缅因州",
	"Montana": "蒙大拿州", "Rhode Island": "罗得岛州", "Delaware": "特拉华州", "South Dakota": "南达科他州",
	"North Dakota": "北达科他州", "Alaska": "阿拉斯加州", "Vermont": "佛蒙特州", "Wyoming": "怀俄明州",
	"District of Columbia": "华盛顿特区",
	"Queensland": "昆士兰州", "New South Wales": "新南威尔士州", "Victoria": "维多利亚州", "Western Australia": "西澳大利亚州",
	"England": "英格兰", "Scotland": "苏格兰", "Wales": "威尔士", "Northern Ireland": "北爱尔兰",
	"Ontario": "安大略省", "Quebec": "魁北克省", "British Columbia": "不列颠哥伦比亚省", "Alberta": "艾伯塔省",
	"Bavaria": "巴伐利亚州", "Hesse": "黑森州", "North Rhine-Westphalia": "北威州", "Baden-Württemberg": "巴符州",
	"Berlin": "柏林", "Moscow": "莫斯科", "Moskva": "莫斯科", "Sao Paulo": "圣保罗州", "São Paulo": "圣保罗州",
	"Tokyo": "东京都", "Tokyo-to": "东京都", "Osaka": "大阪府", "Ile-de-France": "法兰西岛大区",
	"Île-de-France": "法兰西岛大区", "Central Java": "中爪哇省", "West Java": "西爪哇省", "East Java": "东爪哇省",
}

func normalizeCountryCN(cc, zh, en string) string {
	if v, ok := countryOverridesCN[cc]; ok {
		return v
	}
	if zh != "" {
		return zh
	}
	if en != "" {
		return en
	}
	return cc
}

func (g *GeoLocator) Lookup(ipStr string) GeoInfo {
	ipStr = strings.TrimSpace(ipStr)
	if isLoopbackIP(ipStr) {
		return GeoInfo{Label: "本机回环", Short: "本机", Country: "本机", Lat: 0, Lon: 0}
	}
	ip := net.ParseIP(ipStr)
	if ip == nil || ip.IsPrivate() {
		return GeoInfo{Label: "内网地址", Short: "内网", Country: "内网"}
	}
	g.mu.RLock()
	if gi, ok := g.cache[ipStr]; ok {
		cp := *gi
		g.mu.RUnlock()
		return cp
	}
	r := g.reader
	g.mu.RUnlock()

	out := GeoInfo{CountryCode: "", Label: "未知地区", Short: "未知"}
	if r != nil {
		var rec mmdbCityRecord
		if err := r.Lookup(ip, &rec); err == nil {
			cc := strings.ToUpper(strings.TrimSpace(rec.Country.ISOCode))
			zh := rec.Country.Names["zh-CN"]
			en := rec.Country.Names["en"]
			countryCN := normalizeCountryCN(cc, zh, en)
			out.CountryCode = cc
			out.Country = countryCN
			out.Lat = rec.Location.Latitude
			out.Lon = rec.Location.Longitude
			subEN := ""
			if len(rec.Subdivisions) > 0 {
				subEN = rec.Subdivisions[0].Names["en"]
			}
			subCN := subEN
			if v, ok := subOverridesCN[subEN]; ok {
				subCN = v
			}
			out.Sub = subCN
			out.City = rec.City.Names["en"]
			if cc == "HK" || cc == "MO" || cc == "TW" || cc == "SG" {
				out.Label = countryCN
				out.Short = strings.TrimPrefix(strings.TrimPrefix(countryCN, "中国"), "")
			} else if subCN != "" {
				out.Label = countryCN + " · " + subCN
				if len([]rune(subCN)) <= 6 {
					out.Short = subCN
				} else {
					out.Short = countryCN
				}
			} else {
				out.Label = countryCN
				out.Short = countryCN
			}
			if out.Country == "" {
				out.Country = "未知地区"
			}
		}
	}

	g.mu.Lock()
	if len(g.cache) > 65536 {
		g.cache = make(map[string]*GeoInfo, 8192)
	}
	cp := out
	g.cache[ipStr] = &cp
	g.mu.Unlock()
	return out
}

func (g *GeoLocator) Close() {
	if g != nil && g.reader != nil {
		_ = g.reader.Close()
	}
}
